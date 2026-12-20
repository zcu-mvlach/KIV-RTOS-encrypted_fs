#pragma once

#include <fs/filesystem.h>
#include <fs/encryption_params.h>
#include <cipher/record_cipher.h>

// delka prefixu nonce (8 B), ktery si kazdy dekorator nahodne vygeneruje; zbytek nonce je citac sifry
constexpr uint32_t Encrypted_Nonce_Prefix_Len = 8;

/**
 * @brief Rezie zaznamu: kolik bajtu sifra pridava k plaintextu (hlavicka + nonce + tag)
 * @param info Informace o sifre (IRecord_Cipher::Info())
 * @return Pocet bajtu navic na drate (XOR: 20)
 */
inline uint32_t Encrypted_Overhead_Len(const TCipher_Info& info) {
    return info.header_len + info.nonce_len + info.tag_len;
}

/**
 * @brief Dekorator otevreneho souboru: zapisy sifruje a cteni desifruje pres IRecord_Cipher
 *
 * - Jeden zapis aplikace = jeden nezavisly zaznam na kanalu (zadne deleni, zadne tiche useknuti).
 * - Velikost #N v ceste sifrovaneho otevreni je plaintext; rezii k ni pridava CFilesystem::Open.
 *   Zapis je omezen na mMax_Plain = min(max_plain, kapacita - rezie), takze zaznam se do kanalu vejde.
 * - Kazdy zaznam ma AAD = identifikator kanalu (cesta bez #N), takze zaznam nejde zkopirovat do jineho kanalu.
 * - Cteni vrati plaintext. Kdyz se zaznam nevejde do bufferu aplikace, zbytek zustane v mPlain_Buf
 *   pro dalsi cteni.
 * - Roura je proud bajtu: zaznam se sklada podle hlavicky (Parse_Header). Zaznam s chybou autentizace
 *   se spotrebuje cely, takze proud zustava zarovnany. Chyba hlavicky nebo cteni uprostred zaznamu proud
 *   rozbije: cteni vrati 0 s Bad_Format. Roura pak zahodi vsechna cekajici data (Discard_Unread) a dalsi cteni
 *   ceka na hlavicku dalsiho celeho zaznamu, takze se roura obnovi sama. Soubor bez Discard_Unread (UART)
 *   zustane rozbity, dokud se handle neotevre znovu.
 * - Chyba cteni (Auth_Failed, Replay, ...) se da zjistit pres ioctl(NIOCtl_Operation::Get_Last_Error).
 *
 * @note
 * Zivotnost: objekt vlastni CFilesystem::Release_Opened_File (Is_Owned_By_Handle() je true).
 * Close() uvolni kontext a buffery a zavre vnitrni soubor, ale objekt nesmaze.
 *
 * @note
 * Wait a Try_Wait_All_Reserve hlasi pripraveno, kdyz je plaintext uz v bufferu, jinak se ptaji
 * vnitrniho souboru. Vnitrni "pripraveno" znamena surovy zaznam, ne overeny plaintext: read pak
 * muze vratit 0 a chyba je dostupna pres Get_Last_Error.
 */
class CEncrypted_File final : public IFile {
    private:
        // vnitrni soubor (kanal), na ktery se zaznamy zapisuji a z nehoz se ctou
        IFile* mInner;
        // rezim otevreni; urcuje, zda jsou povolene zapis a cteni
        NFile_Open_Mode mMode;
        // sifra (sdilena instance bez stavu)
        const IRecord_Cipher* mCipher;

        // kontext sifry (klic, citace), alokuje se podle Info().context_size
        void* mCtx = nullptr;
        // buffer pro zaznam (nejvetsi zaznam podle Info())
        uint8_t* mRec_Buf = nullptr;
        // buffer pro desifrovany plaintext, ktery jeste nebyl precten aplikaci
        uint8_t* mPlain_Buf = nullptr;
        // platnych bajtu v mPlain_Buf a kolik z nich uz aplikace precetla
        uint32_t mPlain_Len = 0;
        uint32_t mPlain_Pos = 0;

        // nejvetsi plaintext jednoho zapisu: min(max_plain, kapacita kanalu - rezie); nastavuje se v Create
        uint32_t mMax_Plain = 0;

        // posledni chyba operace (dotaz pres ioctl Get_Last_Error)
        NEncrypted_File_Error mLast_Error = NEncrypted_File_Error::Ok;

        // nahodny prefix nonce teto instance (z TRNG, nastavuje se v Create)
        uint8_t mNonce_Prefix[Encrypted_Nonce_Prefix_Len] = {};

        // AAD sifry: identifikator kanalu (cesta bez velikosti #N); kopie v jadre, nastavuje se v Create
        uint8_t* mAad = nullptr;
        uint32_t mAad_Len = 0;
        // ochrana proti opakovanemu Close()
        bool mClosed = false;

        // vnitrni soubor je proud bajtu (Preserves_Message_Boundaries() == false): zaznam se sklada z kusu podle hlavicky
        bool mStream = false;
        // proud je rozbity (hranice zaznamu ztracena): dalsi cteni vraci 0 s Bad_Format; roura se obnovi sama (Discard_Unread), UART ne
        bool mStream_Broken = false;

    private:
        /**
         * @brief Konstruktor, vola se jen z Create (objekt se alokuje a konstruuje v jadre)
         * @param inner Vnitrni soubor, jehoz vlastnictvi prebira dekorator pres Close()
         * @param mode Rezim otevreni (read/write)
         * @param cipher Sifra; jeji Info() urcuje velikosti bufferu
         */
        CEncrypted_File(IFile* inner, NFile_Open_Mode mode, const IRecord_Cipher* cipher);

        /**
         * @brief Zjistuje, zda vyrovnavaci pamet obsahuje neprectena desifrovana data.
         * @return true, pokud jsou k dispozici neprectena data, jinak false.
         */
        bool Has_Buffered_Plain() const { return mPlain_Pos < mPlain_Len; }
        
        /**
         * @brief Zjistuje, zda aktualni rezim otevreni souboru umoznuje cteni.
         * @return true, pokud je cteni povoleno, jinak false.
         */
        bool Mode_Allows_Read() const { return mMode != NFile_Open_Mode::Write_Only; }
        
        /**
         * @brief Zjistuje, zda aktualni rezim otevreni souboru umoznuje zapis.
         * @return true, pokud je zapis povolen, jinak false.
         */
        bool Mode_Allows_Write() const { return mMode != NFile_Open_Mode::Read_Only; }
        
        /**
         * @brief Nastavuje kod posledni chyby.
         * @param error Kod chyby, ktery ma byt ulozen.
         */
        void Set_Last_Error(NEncrypted_File_Error error) { mLast_Error = error; }

        /**
         * @brief Nacte jeden zaznam z vnitrniho souboru (blokuje do dalsi generace) a desifruje ho
         * @return true pokud je v mPlain_Buf platny plaintext (i prazdny); false pri chybe (nastavi se mLast_Error)
         */
        bool Receive_Record();

        /**
         * @brief Proud (roura): nacte presne len bajtu z vnitrniho souboru, ktery muze vracet kusy
         * @param dst Cil v jadre, prostor pro len bajtu
         * @param len Pocet bajtu; volajici zarucuje 1 az zbytek bufferu (nikdy 0)
         * @return true pokud se nacetlo vse; false, pokud vnitrni soubor vratil 0 (chyba)
         */
        bool Read_Exact(uint8_t* dst, uint32_t len);

        /**
         * @brief Proud (roura): precte hlavicku, z ni delku zaznamu (Parse_Header) a dokonci zaznam do mRec_Buf
         * @param rec_len Vystup: celkova delka zaznamu
         * @return true pri uspechu; false pri chybe (chyba v mLast_Error, proud se vyprazdni nebo oznaci jako rozbity)
         */
        bool Read_Stream_Record(uint32_t& rec_len);

        /**
         * @brief Vynuluje mRec_Buf, zahodi plaintext z bufferu a zahodi vsechna data v roure (Discard_Unread);
         *        kdyz roura nelze vyprazdnit (soubor bez Discard_Unread), proud se oznaci jako rozbity
         * @param error Chyba, ktera se ulozi pro Get_Last_Error
         * @return vzdy false (chyba pro volajiciho)
         */
        bool Fail_Stream(NEncrypted_File_Error error);

        /**
         * @brief Zkopiruje bufferovany plaintext do bufferu aplikace; po precteni celeho zaznamu ho vynuluje
         * @param buffer Overeny buffer aplikace
         * @param max_len Nejvice bajtu, ktere se smi zapsat
         * @return Pocet zkopirovanych bajtu
         */
        uint32_t Copy_Buffered_Plain(char* buffer, uint32_t max_len);

        // vynuluje a zahodi zbyvajici plaintext
        void Discard_Buffered_Plain();

        /**
         * @brief Vynuluje citlive data a uvolni kontext a buffery; bezpecne opakovatelne (uvolni jen nenulove ukazatele)
         * @note Nemaze vnitrni soubor ani sebe, to resi Close a Release_Opened_File
         */
        void Free_Resources();

        /**
         * @brief Vygeneruje nahodny nonce prefix z TRNG (TRNG se otevre jen na dobu generovani)
         * @param prefix Vystup, Encrypted_Nonce_Prefix_Len bajtu
         * @return true pokud se najde prefix, ktery neni nulovy a jehoz dve slova nejsou shodna;
         *         false po vycerpani pokusu nebo pri chybe TRNG (Get_Checked_Random_Number)
         */
        static bool Generate_Nonce_Prefix(uint8_t* prefix);

    public:
        /**
         * @brief Vytvori dekorator nad otevrenym souborem
         *
         * Overi kapacitu kanalu raw->Get_Capacity() (musi byt vetsi nez rezie zaznamu; 0 = bez kapacity, odmitne se), alokuje kontext
         * a buffery, vygeneruje prefix nonce a inicializuje kontext klicem. Pri chybe uvolni vse, co vytvoril,
         * a raw soubor NECHA volajicimu.
         *
         * @param raw Otevreny vnitrni soubor (jeho vlastnictvi prechazi na dekorator pri uspechu)
         * @param mode Rezim otevreni
         * @param cipher Sifra (sdilena instance z CCipher_Manager)
         * @param req Kopie klice v jadre; volajici ho po volani vynuluje
         * @param channel_id Identifikator kanalu (cesta bez #N) v jadre; zkopiruje se jako AAD kazdeho zaznamu
         * @param channel_id_len Delka identifikatoru: 1 az MaxPathLength bajtu
         * @return Novy dekorator, nebo nullptr pri chybe (nebo pri neplatne delce identifikatoru)
         */
        static IFile* Create(IFile* raw, NFile_Open_Mode mode, const IRecord_Cipher* cipher, const TEncryption_Request& req,
                             const char* channel_id, uint32_t channel_id_len);

        /**
         * @brief Pripravi zdroj nonce: otevre TRNG a drzi ho otevreny (sTRNG_Held), takze warm-up probehne hned
         *
         * Vola se z _kernel_main pred planovacem. Pri vyprseni warm-up limitu zustane generator zapnuty (mWarming),
         * prvni sifrovane otevreni warm-up dokonci. Kdyby se otevreni nepovedlo, Generate_Nonce_Prefix ho zkusi znovu.
         *
         * @note UNVERIFIED: doba warm-up na hardwaru neni znama (odhad ~9 s); ZeroMate je pripraven hned
         */
        static void Prepare_Nonce_Source();

        /**
         * @brief Zasifruje data do jednoho zaznamu a zapise ho do vnitrniho souboru
         * @param buffer Plaintext v pameti aplikace (overeny rozsah)
         * @param num Delka plaintextu; 0 nic nezapise a nespotrebuje nonce; nesmi presahnout mMax_Plain (Too_Long)
         * @return num pri uspechu, jinak 0 (chyba v Get_Last_Error)
         */
        uint32_t Write(const char* buffer, uint32_t num) override;

        /**
         * @brief Vrati plaintext nejdrive z bufferu, pak z noveho zaznamu (blokuje, dokud zaznam neprijde)
         * @param buffer Buffer aplikace (overi se na min(num, max_plain) bajtu)
         * @param num Velikost bufferu
         * @return Pocet bajtu plaintextu, 0 pri chybe (duvod v Get_Last_Error)
         */
        uint32_t Read(char* buffer, uint32_t num) override;

        // uvolni kontext a buffery, zavre vnitrni soubor pres CFilesystem::Release_Opened_File; objekt nemaze
        bool Close() override;

        // Get_Last_Error vrati chybu dekoratoru; ostatni operace jdou do vnitrniho souboru
        bool IOCtl(NIOCtl_Operation op, void* ctlptr) override;

        // true hned, kdyz je plaintext v bufferu, jinak se ceka na vnitrni soubor
        bool Wait(uint32_t count) override;
        bool Try_Wait_All_Reserve(uint32_t count) override;
        bool Wait_All_Acquire(uint32_t count) override;

        // ostatni operace cekani se predavaji vnitrnimu souboru
        uint32_t Notify(uint32_t count) override;
        void Wait_Enqueue_Current() override;
        bool Wait_Dequeue_Process(uint32_t pid) override;

        // dekorator je objekt jednoho otevreni, takze ho po zavreni smaze Release_Opened_File
        bool Is_Owned_By_Handle() const override { return true; }

        // vnitrni soubor, aby Notify_Process mohl porovnat skutecny kanal
        IFile* Get_Raw() override { return mInner; }
};
