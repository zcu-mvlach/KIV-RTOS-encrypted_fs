#include <fs/encrypted_file.h>

#include <cipher/cipher_utils.h>
#include <drivers/trng.h>
#include <memory/kernel_heap.h>
#include <memory/memmap.h>
#include <process/broadcast_channel.h>

namespace {
    // kolik pokusu na vygenerovani unikatniho prefixu nonce
    constexpr uint32_t Nonce_Prefix_Attempts = 4;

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

CEncrypted_File* CEncrypted_File::sLive_Head = nullptr;

CEncrypted_File::CEncrypted_File(IFile* inner, NFile_Open_Mode mode, const IRecord_Cipher* cipher)
    : IFile(inner->Get_File_Type()), mInner(inner), mMode(mode), mCipher(cipher) {
    //
}

IFile* CEncrypted_File::Create(IFile* raw, NFile_Open_Mode mode, const IRecord_Cipher* cipher, const TEncryption_Request& req) {
    if (!raw || !cipher) {
        return nullptr;
    }

    // dekorator nad dekoratorem se nepodporuje: Get_Raw() vraci sam sebe jen u surovych souboru
    if (raw->Get_Raw() != raw) {
        return nullptr;
    }

    // jen broadcast kanal: pipe a UART se odmitnou (zatim neimplementovano), kontrola typu je pred static_cast
    if (raw->Get_File_Type() != NFile_Type_Major::Broadcast) {
        return nullptr;
    }

    const TCipher_Info& info = cipher->Info();

    // kanal musi pojmout nejvetsi zaznam, jinak by se Write mohl tise useknout
    const CBroadcast_Channel* channel = static_cast<const CBroadcast_Channel*>(raw);
    if (channel->Get_Capacity() < Max_Record_Len(info)) {
        return nullptr;
    }

    // objekt alokujeme bez konstruktoru (new by pri selhani alokace zavolal konstruktor na nullptr)
    void* memory = sKernelMem.Alloc(sizeof(CEncrypted_File));
    if (!memory) {
        return nullptr;
    }

    CEncrypted_File* file = new (memory) CEncrypted_File(raw, mode, cipher);

    file->mCtx = sKernelMem.Alloc(info.context_size);
    file->mRec_Buf = static_cast<uint8_t*>(sKernelMem.Alloc(Max_Record_Len(info)));
    file->mPlain_Buf = static_cast<uint8_t*>(sKernelMem.Alloc(info.max_plain));

    // kazdy krok je az po predchozim, takze pri chybe se pouzije jen to, co uspelo
    const bool buffers_ok = file->mCtx && file->mRec_Buf && file->mPlain_Buf;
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

    // registrace az po uspesne inicializaci (seznam se meni jen tady a v Close)
    Live_Add(file);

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

    if (num > mCipher->Info().max_plain) {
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
    const NCipher_Result result = mCipher->Encrypt(mCtx, nullptr, 0, plain, num, mRec_Buf, rec_len);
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

    // blokujici cteni: vrati az novou generaci zaznamu (raw zaznam se jeste neoveruje)
    const uint32_t rec_len = mInner->Read(reinterpret_cast<char*>(mRec_Buf), Max_Record_Len(info));

    uint32_t plain_len = 0;
    const NCipher_Result result = mCipher->Decrypt(mCtx, nullptr, 0, mRec_Buf, rec_len, mPlain_Buf, plain_len);
    if (result != NCipher_Result::Ok) {
        // pri jakekoli chybe nesmi aplikace dostat zadny (ani castecny) plaintext
        Discard_Buffered_Plain();
        Set_Last_Error(Map_Cipher_Result(result));
        return false;
    }

    mPlain_Len = plain_len;
    mPlain_Pos = 0;
    return true;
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

    Live_Remove(this);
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
    if (Has_Buffered_Plain()) {
        return true;
    }

    return mInner->Wait(count);
}

bool CEncrypted_File::Try_Wait_All_Reserve(uint32_t count) {
    if (Has_Buffered_Plain()) {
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

void CEncrypted_File::Live_Add(CEncrypted_File* file) {
    file->mNext_Live = sLive_Head;
    sLive_Head = file;
}

void CEncrypted_File::Live_Remove(CEncrypted_File* file) {
    // prochazime ukazatele na ukazatele, takze se odebere i prvni prvek bez zvlastni vetve
    CEncrypted_File** link = &sLive_Head;

    while (*link) {
        if (*link == file) {
            *link = file->mNext_Live;
            file->mNext_Live = nullptr;
            return;
        }

        link = &(*link)->mNext_Live;
    }
}

bool CEncrypted_File::Is_Prefix_Live(const uint8_t* prefix) {
    for (CEncrypted_File* itr = sLive_Head; itr != nullptr; itr = itr->mNext_Live) {
        if (Const_Time_Equal(itr->mNonce_Prefix, prefix, Encrypted_Nonce_Prefix_Len)) {
            return true;
        }
    }

    return false;
}

bool CEncrypted_File::Generate_Nonce_Prefix(uint8_t* prefix) {
    // TRNG musi byt otevreny, jinak vraci konstantu; zavirame ho hned po generovani
    if (!sTRNG.Open(false)) {
        return false;
    }

    // prefix ze dvou 32bitovych slov (8 B) v poradi little-endian
    const uint32_t word_len = sizeof(uint32_t);
    bool found = false;

    for (uint32_t attempt = 0; attempt < Nonce_Prefix_Attempts && !found; attempt++) {
        Store_U32_LE(prefix, sTRNG.Get_Random_Number());
        Store_U32_LE(prefix + word_len, sTRNG.Get_Random_Number());

        // nulovy prefix a prefix uz pouzity jinym zivym dekoratorem se odmitaji
        found = !Is_All_Zero(prefix, Encrypted_Nonce_Prefix_Len) && !Is_Prefix_Live(prefix);
    }

    sTRNG.Close();
    return found;
}
