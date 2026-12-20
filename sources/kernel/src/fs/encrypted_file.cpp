#include <fs/encrypted_file.h>

#include <cipher/cipher_utils.h>
#include <drivers/trng.h>
#include <memory/kernel_heap.h>
#include <memory/memmap.h>
#include <stdstring.h>

namespace {
    // kolik pokusu na vygenerovani unikatniho prefixu nonce
    constexpr uint32_t Nonce_Prefix_Attempts = 4;

    // vrstva sifrovani drzi TRNG otevreny od prvniho uspesneho otevreni: warm-up tak probehne jen jednou
    // a nezavira se. Exkluzivni otevreni DEV:trng pak selze, dokud ho vrstva drzi. Pri chybe se priste zkusi znovu.
    bool sTRNG_Held = false;

    // nejvetsi zaznam na drate: hlavicka + nonce + plaintext + tag
    uint32_t Max_Record_Len(const TCipher_Info& info) {
        return info.header_len + info.nonce_len + info.max_plain + info.tag_len;
    }

    // prevod vysledku sifry na chybu rozhrani; explicitni switch, ne pretypovani
    NEncrypted_File_Error Map_Cipher_Result(NCipher_Result result) {
        switch (result) {
            case NCipher_Result::Ok:               return NEncrypted_File_Error::Ok;
            case NCipher_Result::Bad_Argument:     return NEncrypted_File_Error::Bad_Argument;
            case NCipher_Result::Bad_Format:       return NEncrypted_File_Error::Bad_Format;
            case NCipher_Result::Auth_Failed:      return NEncrypted_File_Error::Auth_Failed;
            case NCipher_Result::Replay:           return NEncrypted_File_Error::Replay;
            case NCipher_Result::Nonce_Exhausted:  return NEncrypted_File_Error::Nonce_Exhausted;
        }

        // neznamy vysledek sifry nesmi projit jako uspech
        return NEncrypted_File_Error::Io_Error;
    }

    // true, pokud zaznam nese nonce prefix stejny jako tento handle; kratsi zaznam se neporovnava (hlasi ho Decrypt)
    bool Carries_Own_Prefix(const uint8_t* rec, uint32_t rec_len, uint32_t prefix_pos, const uint8_t* own_prefix) {
        if (rec_len < prefix_pos + Encrypted_Nonce_Prefix_Len) {
            return false;
        }

        return Const_Time_Equal(rec + prefix_pos, own_prefix, Encrypted_Nonce_Prefix_Len);
    }

    // true, pokud jsou vsechny bajty nulove
    bool Is_All_Zero(const uint8_t* bytes, uint32_t len) {
        for (uint32_t i = 0; i < len; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }

        return true;
    }
}

CEncrypted_File::CEncrypted_File(IFile* inner, NFile_Open_Mode mode, const IRecord_Cipher* cipher)
    : IFile(inner->Get_File_Type()), mInner(inner), mMode(mode), mCipher(cipher) {
    //
}

IFile* CEncrypted_File::Create(IFile* raw, NFile_Open_Mode mode, const IRecord_Cipher* cipher, const TEncryption_Request& req,
                               const char* channel_id, uint32_t channel_id_len) {
    if (!raw || !cipher) {
        return nullptr;
    }

    // AAD musi byt neprazdne a vejit se do cesty; jinak by se zaznamy nedaly svazat s kanalem
    if (!channel_id || channel_id_len == 0 || channel_id_len > MaxPathLength) {
        return nullptr;
    }

    // dekorator nad dekoratorem se nepodporuje: Get_Raw() vraci sam sebe jen u surovych souboru
    if (raw->Get_Raw() != raw) {
        return nullptr;
    }

    const TCipher_Info& info = cipher->Info();

    // kanal musi pojmout rezii zaznamu a aspon 1 B plaintextu; soubor bez kapacity (Get_Capacity() == 0, napr. UART) se odmitne
    // velikost #N uz v ceste obsahuje rezii (CFilesystem::Open)
    const uint32_t overhead = Encrypted_Overhead_Len(info);
    const uint32_t capacity = raw->Get_Capacity();
    if (capacity <= overhead) {
        return nullptr;
    }

    // plaintext jednoho zapisu: nejvis max_plain a zaroven tak, aby zaznam (rezie + plaintext) nepresahl kanal
    const uint32_t capacity_plain = capacity - overhead;
    const uint32_t max_plain = (info.max_plain < capacity_plain) ? info.max_plain : capacity_plain;

    // objekt alokujeme bez konstruktoru (new by pri selhani alokace zavolal konstruktor na nullptr)
    void* memory = sKernelMem.Alloc(sizeof(CEncrypted_File));
    if (!memory) {
        return nullptr;
    }

    CEncrypted_File* file = new (memory) CEncrypted_File(raw, mode, cipher);
    file->mMax_Plain = max_plain;
    // zaznamy se ctou cele jen u zpravoveho kanalu (broadcast); u proudu (roura) se skladaji podle hlavicky
    file->mStream = !raw->Preserves_Message_Boundaries();

    file->mCtx = sKernelMem.Alloc(info.context_size);
    file->mRec_Buf = static_cast<uint8_t*>(sKernelMem.Alloc(Max_Record_Len(info)));
    file->mPlain_Buf = static_cast<uint8_t*>(sKernelMem.Alloc(info.max_plain));

    // AAD si kopirujeme do vlastni pameti; chybejici alokace se odchyti spolecnou kontrolou buffers_ok
    file->mAad = static_cast<uint8_t*>(sKernelMem.Alloc(channel_id_len));
    if (file->mAad) {
        memcpy(channel_id, file->mAad, channel_id_len);
        file->mAad_Len = channel_id_len;
    }

    // kazdy krok je az po predchozim, takze pri chybe se pouzije jen to, co uspelo
    const bool buffers_ok = file->mCtx && file->mRec_Buf && file->mPlain_Buf && file->mAad;
    const bool prefix_ok = buffers_ok && Generate_Nonce_Prefix(file->mNonce_Prefix);
    const bool context_ok = prefix_ok &&
        cipher->Init_Context(file->mCtx, req.key, req.key_len, file->mNonce_Prefix) == NCipher_Result::Ok;

    if (!context_ok) {
        // vse, co vzniklo, vynulujeme a uvolnime; raw soubor nechavame volajicimu
        file->Free_Resources();
        file->~CEncrypted_File();
        sKernelMem.Free(memory);
        return nullptr;
    }

    return file;
}

uint32_t CEncrypted_File::Write(const char* buffer, uint32_t num) {
    if (!Mode_Allows_Write()) {
        Set_Last_Error(NEncrypted_File_Error::Wrong_Mode);
        return 0;
    }

    // prazdny zapis nespotrebuje nonce a nic nezapise
    if (num == 0) {
        Set_Last_Error(NEncrypted_File_Error::Ok);
        return 0;
    }

    // zaznam (rezie + num) se musi vejit do kanalu; mMax_Plain to zarucuje uz v Create
    if (num > mMax_Plain) {
        Set_Last_Error(NEncrypted_File_Error::Too_Long);
        return 0;
    }

    if (!mem::Is_User_Range(reinterpret_cast<uint32_t>(buffer), num)) {
        Set_Last_Error(NEncrypted_File_Error::Bad_Argument);
        return 0;
    }

    // zaznam se sifruje rovnou z pameti aplikace; jeji rozsah je overeny a aplikace je v SWI zablokovana
    const uint8_t* plain = reinterpret_cast<const uint8_t*>(buffer);
    uint32_t rec_len = 0;
    const NCipher_Result result = mCipher->Encrypt(mCtx, mAad, mAad_Len, plain, num, mRec_Buf, rec_len);
    if (result != NCipher_Result::Ok) {
        Set_Last_Error(Map_Cipher_Result(result));
        return 0;
    }

    // cely zaznam musi odejit; castecny zapis by nechal na drate poskozeny zaznam
    const uint32_t written = mInner->Write(reinterpret_cast<const char*>(mRec_Buf), rec_len);
    if (written != rec_len) {
        Set_Last_Error(NEncrypted_File_Error::Io_Error);
        return 0;
    }

    Set_Last_Error(NEncrypted_File_Error::Ok);
    return num;
}

uint32_t CEncrypted_File::Read(char* buffer, uint32_t num) {
    // rozbity proud (soubor bez Discard_Unread, napr. UART) nema zarovnani: zadna data uz nesmi odejit, dokud se handle znovu neotevre
    if (mStream_Broken) {
        Set_Last_Error(NEncrypted_File_Error::Bad_Format);
        return 0;
    }

    if (!Mode_Allows_Read()) {
        Set_Last_Error(NEncrypted_File_Error::Wrong_Mode);
        return 0;
    }

    if (num == 0) {
        Set_Last_Error(NEncrypted_File_Error::Ok);
        return 0;
    }

    // aplikace dostane nejvyse max_plain bajtu z jednoho zaznamu, overujeme jen tolik (a to pred blokujicim cekanim)
    const uint32_t max_plain = mCipher->Info().max_plain;
    const uint32_t chunk_len = (num < max_plain) ? num : max_plain;
    if (!mem::Is_User_Range(reinterpret_cast<uint32_t>(buffer), chunk_len)) {
        Set_Last_Error(NEncrypted_File_Error::Bad_Argument);
        return 0;
    }

    // zbyvajici plaintext ze stareho zaznamu ma prednost; novy zaznam se ceka jen tehdy, kdyz zadny nezbyl
    if (!Has_Buffered_Plain() && !Receive_Record()) {
        return 0;
    }

    Set_Last_Error(NEncrypted_File_Error::Ok);
    return Copy_Buffered_Plain(buffer, chunk_len);
}

bool CEncrypted_File::Receive_Record() {
    const TCipher_Info& info = mCipher->Info();

    uint32_t rec_len = 0;
    if (mStream) {
        // roura: zaznam se sklada z kusu podle hlavicky
        if (!Read_Stream_Record(rec_len)) {
            return false;
        }

        // odraz: UART je obousmerny jeden handle se stejnym klicem a AAD, takze vlastni zaznam se da poslat zpet a prijme se.
        // Zaznam s vlastnim prefixem nonce se odmitne jako Replay; cely zaznam je uz precten, takze proud zustava zarovnany
        if (Carries_Own_Prefix(mRec_Buf, rec_len, info.header_len, mNonce_Prefix)) {
            Discard_Buffered_Plain();
            Secure_Zero(mRec_Buf, Max_Record_Len(info));
            Set_Last_Error(NEncrypted_File_Error::Replay);
            return false;
        }
    } else {
        // broadcast: blokujici cteni vrati az novou generaci zpravy (raw zaznam se jeste neoveruje)
        rec_len = mInner->Read(reinterpret_cast<char*>(mRec_Buf), Max_Record_Len(info));
    }

    uint32_t plain_len = 0;
    const NCipher_Result result = mCipher->Decrypt(mCtx, mAad, mAad_Len, mRec_Buf, rec_len, mPlain_Buf, plain_len);
    if (result != NCipher_Result::Ok) {
        // pri jakekoli chybe nesmi aplikace dostat zadny (ani castecny) plaintext; zaznam se take vynuluje
        Discard_Buffered_Plain();
        Secure_Zero(mRec_Buf, Max_Record_Len(info));
        Set_Last_Error(Map_Cipher_Result(result));
        return false;
    }

    mPlain_Len = plain_len;
    mPlain_Pos = 0;
    return true;
}

bool CEncrypted_File::Read_Stream_Record(uint32_t& rec_len) {
    const TCipher_Info& info = mCipher->Info();
    const uint32_t max_rec_len = Max_Record_Len(info);

    // 1) hlavicka: bez ni neni znama hranice zaznamu
    if (!Read_Exact(mRec_Buf, info.header_len)) {
        return Fail_Stream(NEncrypted_File_Error::Io_Error);
    }

    // 2) celkova delka z hlavicky (TM2: Parse_Header); nad rozsah se odmitne, aby zapis nesel za mRec_Buf
    uint32_t total_len = 0;
    const NCipher_Result header_result = mCipher->Parse_Header(mRec_Buf, info.header_len, total_len);
    if (header_result != NCipher_Result::Ok) {
        return Fail_Stream(Map_Cipher_Result(header_result));
    }

    const bool total_in_range = (total_len > info.header_len) && (total_len <= max_rec_len);
    if (!total_in_range) {
        return Fail_Stream(NEncrypted_File_Error::Bad_Format);
    }

    // 3) zbytek zaznamu (nonce, data, tag); delka je aspon 1 a nejvys max_rec_len - header_len
    const uint32_t body_len = total_len - info.header_len;
    if (!Read_Exact(mRec_Buf + info.header_len, body_len)) {
        return Fail_Stream(NEncrypted_File_Error::Io_Error);
    }

    rec_len = total_len;
    return true;
}

bool CEncrypted_File::Read_Exact(uint8_t* dst, uint32_t len) {
    // volajici zarucuje 1 <= len <= zbytek bufferu; kazdy pruchod dostane aspon 1 bajt, takze smycka skonci nejpozdeji po len pruchodech
    uint32_t got = 0;
    while (got < len) {
        const uint32_t part = mInner->Read(reinterpret_cast<char*>(dst + got), len - got);

        // 0 je chyba roury; vetsi kus nez zbyva by znamenal zapis za cil
        const uint32_t remaining = len - got;
        if (part == 0 || part > remaining) {
            return false;
        }

        got += part;
    }

    return true;
}

bool CEncrypted_File::Fail_Stream(NEncrypted_File_Error error) {
    // rozpracovany zaznam i plaintext z bufferu se vynuluji, nic z nich aplikace nedostane
    Secure_Zero(mRec_Buf, Max_Record_Len(mCipher->Info()));
    Discard_Buffered_Plain();

    // bez hranice zaznamu nelze dalsi kusy zarovnat, takze se zahodi vsechno, co je v roure (zaznamy za rozbitym).
    // CPipe::Write zapisuje cely zaznam najednou a SWI bezi s maskovanymi IRQ na jednom jadre, takze dalsi bajt
    // po zahozeni zacina hlavickou. Soubor bez Discard_Unread (UART) zustava rozbity, dokud se neotevre znovu.
    mStream_Broken = !mInner->Discard_Unread();

    Set_Last_Error(error);
    return false;
}

uint32_t CEncrypted_File::Copy_Buffered_Plain(char* buffer, uint32_t max_len) {
    const uint32_t available = mPlain_Len - mPlain_Pos;
    const uint32_t copy_len = (max_len < available) ? max_len : available;

    for (uint32_t i = 0; i < copy_len; i++) {
        buffer[i] = static_cast<char>(mPlain_Buf[mPlain_Pos + i]);
    }

    mPlain_Pos += copy_len;

    // cely zaznam je precten, takze se plaintext z jadra vynuluje
    if (!Has_Buffered_Plain()) {
        Discard_Buffered_Plain();
    }

    return copy_len;
}

void CEncrypted_File::Discard_Buffered_Plain() {
    if (mPlain_Buf) {
        Secure_Zero(mPlain_Buf, mCipher->Info().max_plain);
    }

    mPlain_Len = 0;
    mPlain_Pos = 0;
}

bool CEncrypted_File::Close() {
    // Close se provede prave jednou; druhe volani nesmi znovu uvolnit vnitrni soubor
    if (mClosed) {
        return false;
    }

    mClosed = true;

    Free_Resources();

    // vnitrni soubor uvolnuje spravce souboru (pooly se nemazou, per-open objekty se smazou)
    return sFilesystem.Release_Opened_File(mInner);
}

void CEncrypted_File::Free_Resources() {
    if (mCtx) {
        mCipher->Destroy_Context(mCtx);
        Secure_Zero(mCtx, mCipher->Info().context_size);
        sKernelMem.Free(mCtx);
        mCtx = nullptr;
    }

    if (mRec_Buf) {
        Secure_Zero(mRec_Buf, Max_Record_Len(mCipher->Info()));
        sKernelMem.Free(mRec_Buf);
        mRec_Buf = nullptr;
    }

    if (mPlain_Buf) {
        Discard_Buffered_Plain();
        sKernelMem.Free(mPlain_Buf);
        mPlain_Buf = nullptr;
    }

    // AAD neni tajny, ale vynulujeme ho stejne; ukazatel se nuluje, takze druhe volani nic neuvolni
    if (mAad) {
        Secure_Zero(mAad, mAad_Len);
        sKernelMem.Free(mAad);
        mAad = nullptr;
        mAad_Len = 0;
    }
}

bool CEncrypted_File::IOCtl(NIOCtl_Operation op, void* ctlptr) {
    if (op != NIOCtl_Operation::Get_Last_Error) {
        return mInner->IOCtl(op, ctlptr);
    }

    // vysledek se zapise do 4 B v pameti aplikace; rozsah overime a zapiseme po bajtech (nezavisi na zarovnani)
    if (!mem::Is_User_Range(reinterpret_cast<uint32_t>(ctlptr), sizeof(uint32_t))) {
        return false;
    }

    Store_U32_LE(static_cast<uint8_t*>(ctlptr), static_cast<uint32_t>(mLast_Error));
    return true;
}

bool CEncrypted_File::Wait(uint32_t count) {
    // rozbity proud je hned pripraveny: read vrati 0 s Bad_Format, takze cekani by nikdy nekoncilo
    if (Has_Buffered_Plain() || mStream_Broken) {
        return true;
    }

    return mInner->Wait(count);
}

bool CEncrypted_File::Try_Wait_All_Reserve(uint32_t count) {
    if (Has_Buffered_Plain() || mStream_Broken) {
        return true;
    }

    return mInner->Try_Wait_All_Reserve(count);
}

bool CEncrypted_File::Wait_All_Acquire(uint32_t count) {
    return mInner->Wait_All_Acquire(count);
}

uint32_t CEncrypted_File::Notify(uint32_t count) {
    return mInner->Notify(count);
}

void CEncrypted_File::Wait_Enqueue_Current() {
    mInner->Wait_Enqueue_Current();
}

bool CEncrypted_File::Wait_Dequeue_Process(uint32_t pid) {
    return mInner->Wait_Dequeue_Process(pid);
}

void CEncrypted_File::Prepare_Nonce_Source() {
    // stejne otevreni jako v Generate_Nonce_Prefix, jen drive (pri bootu); vysledek se nepouziva, pri neuspechu se zkusi znovu
    if (!sTRNG_Held) {
        sTRNG_Held = sTRNG.Open(false);
    }
}

bool CEncrypted_File::Generate_Nonce_Prefix(uint8_t* prefix) {
    // TRNG se otevre sdileny pri prvni potrebe a dal zustava otevreny (viz sTRNG_Held); pri chybe otevreni se nic negeneruje
    if (!sTRNG_Held) {
        sTRNG_Held = sTRNG.Open(false);
        if (!sTRNG_Held) {
            return false;
        }
    }

    // prefix ze dvou 32bitovych slov (8 B) v poradi little-endian
    const uint32_t word_len = sizeof(uint32_t);
    bool found = false;
    bool trng_ok = true;

    // chyba TRNG (nepripraveno, opakovane slovo) se nezkousi znovu: cely otevreni selze
    for (uint32_t attempt = 0; attempt < Nonce_Prefix_Attempts && !found && trng_ok; attempt++) {
        uint32_t first_word = 0;
        uint32_t second_word = 0;
        trng_ok = sTRNG.Get_Checked_Random_Number(first_word) && sTRNG.Get_Checked_Random_Number(second_word);

        if (trng_ok) {
            Store_U32_LE(prefix, first_word);
            Store_U32_LE(prefix + word_len, second_word);

            // nulovy prefix a dve stejna slova se odmitaji, zkusi se dalsi pokus
            found = !Is_All_Zero(prefix, Encrypted_Nonce_Prefix_Len) && (first_word != second_word);
        }
    }

    return found;
}
