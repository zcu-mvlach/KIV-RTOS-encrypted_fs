#include <fs/filesystem.h>

#include <memory/kernel_heap.h>
#include <process/process_manager.h>

#include <stdstring.h>

#include <drivers/uart.h>

#include <cipher/cipher.h>
#include <fs/encrypted_file.h>
#include <process/resource_manager.h>

namespace {
    // nejvice cislic za '#' (6 cislic = nejvice 999999 bajtu plaintextu); vetsi cislo se odmitne, nehrozi preteceni
    constexpr uint32_t Max_Size_Digits = 6;

    // buffer pro cislo velikosti v desitkove soustave: 10 cislic uint32 + '\0'
    constexpr uint32_t Size_Text_Len = 11;

    // index, ktery znaci "'#' nenalezen" (rovna se delce cesty)
    uint32_t Find_First_Hash(const char* path, uint32_t path_len) {
        for (uint32_t i = 0; i < path_len; i++) {
            if (path[i] == '#') {
                return i;
            }
        }

        return path_len;
    }

    // delka cesty po ukoncovaci nulu; kdyz nula neni v prvnich MaxPathLength bajtech, vrati MaxPathLength
    uint32_t Bounded_Path_Len(const char* path) {
        uint32_t path_len = 0;
        while (path_len < MaxPathLength && path[path_len] != '\0') {
            path_len++;
        }

        return path_len;
    }

    /**
     * @brief Delka identifikatoru kanalu, ktery se pouzije jako AAD: cesta az k '#' (bez velikosti), jinak cela cesta
     *
     * Vola se s puvodni cestou (pred Expand_Size_Suffix). Expand_Size_Suffix uz odmitl '#' mimo posledni segment,
     * takze prvni '#' je v poslednim segmentu.
     *
     * @param path Cesta zkopirovana do jadra (ukoncena '\0')
     * @return Pocet bajtu identifikatoru (0 az MaxPathLength)
     */
    uint32_t Channel_Id_Len(const char* path) {
        const uint32_t path_len = Bounded_Path_Len(path);
        return Find_First_Hash(path, path_len);
    }

    // index prvniho znaku posledniho segmentu cesty (za poslednim ':' nebo '/')
    uint32_t Find_Last_Segment_Start(const char* path, uint32_t path_len) {
        uint32_t start = 0;

        for (uint32_t i = 0; i < path_len; i++) {
            if (path[i] == ':' || path[i] == '/') {
                start = i + 1;
            }
        }

        return start;
    }

    // "#?" jako posledni dvojice znaku: velikost kanalu je neznama, cesta se nemeni
    bool Is_Unknown_Size_Suffix(const char* path, uint32_t hash, uint32_t path_len) {
        return (path_len == hash + 2) && (path[hash + 1] == '?');
    }

    // zkopiruje cestu vcetne ukoncovaci nuly (path_len < MaxPathLength, takze se vejde)
    void Copy_Path(const char* path, uint32_t path_len, char* out) {
        for (uint32_t i = 0; i <= path_len; i++) {
            out[i] = path[i];
        }
    }

    /**
     * @brief Prepise velikost #N posledniho segmentu cesty na #(N + overhead); N je plaintext, rezii pridava jadro
     *
     * Bez '#' nebo s '#?' se cesta nemeni. Jinak musi byt '#' v poslednim segmentu a za nim jen 1 az 6 cislic
     * (ne nula). Vysledny segment (jmeno#cislice) musi mit nejvys 15 znaku, protoze ovladac broadcastu ho kopiruje
     * do 16 B bufferu (strncpy) a delsi by se tise usekl; cela cesta se musi vejit do MaxPathLength vcetne '\0'.
     *
     * @param path Cesta zkopirovana do jadra (ukoncena '\0')
     * @param overhead Rezie zaznamu v bajtech (Encrypted_Overhead_Len)
     * @param out Vystupni buffer o delce MaxPathLength
     * @return true pokud je out pouzitelna cesta; false pri chybe (nic se neotevira)
     */
    bool Expand_Size_Suffix(const char* path, uint32_t overhead, char* out) {
        // bez ukoncovaci nuly v MaxPathLength bajtech cestu neumime bezpecne cist
        const uint32_t path_len = Bounded_Path_Len(path);
        if (path_len >= MaxPathLength) {
            return false;
        }

        const uint32_t hash = Find_First_Hash(path, path_len);
        if (hash == path_len || Is_Unknown_Size_Suffix(path, hash, path_len)) {
            Copy_Path(path, path_len, out);
            return true;
        }

        // '#' v jinem nez poslednim segmentu by ovladac precetl jako velikost bez rezie; takovou cestu odmitame
        // '#' na prvnim znaku segmentu (napr. "bcast/#64") ovladac nebere jako velikost (cte od i = 1), takze se jmeno tise zmeni
        const uint32_t seg_start = Find_Last_Segment_Start(path, path_len);
        if (hash <= seg_start) {
            return false;
        }

        // cislice jsou az do konce cesty; kontrolujeme pocet (bounded) a pak kazdy znak
        const uint32_t digits_start = hash + 1;
        const uint32_t digit_count = path_len - digits_start;
        if (digit_count == 0 || digit_count > Max_Size_Digits) {
            return false;
        }

        uint32_t plain_size = 0;
        for (uint32_t i = 0; i < digit_count; i++) {
            const char digit_char = path[digits_start + i];
            if (digit_char < '0' || digit_char > '9') {
                return false;
            }

            plain_size = plain_size * 10 + static_cast<uint32_t>(digit_char - '0');
        }

        // #0 by znamenal kanal jen s rezii (0 B plaintextu); nic se neotevira
        if (plain_size == 0) {
            return false;
        }

        // 6 cislic + rezie (desitky B) se do uint32 nevejde do preteceni
        const uint32_t raw_size = plain_size + overhead;
        char raw_digits[Size_Text_Len];
        itoa(raw_size, raw_digits, 10);
        const uint32_t raw_digits_len = strlen(raw_digits);

        // novy posledni segment = jmeno, '#' a nove cislice; musi se vejit do 16 B jmena kanalu (vcetne '\0')
        const uint32_t new_seg_len = (hash - seg_start) + 1 + raw_digits_len;
        const uint32_t new_path_len = seg_start + new_seg_len;
        if (new_seg_len > Max_Broadcast_Channel_Name_Length - 1 || new_path_len >= MaxPathLength) {
            return false;
        }

        // cesta do '#' se zkopiruje, pak nove cislice a ukoncovaci nula
        const uint32_t prefix_len = hash + 1;
        for (uint32_t i = 0; i < prefix_len; i++) {
            out[i] = path[i];
        }

        for (uint32_t i = 0; i < raw_digits_len; i++) {
            out[prefix_len + i] = raw_digits[i];
        }

        out[new_path_len] = '\0';
        return true;
    }
}

CFilesystem sFilesystem;

CFilesystem::CFilesystem() {
    // inicializujeme zakladni strukturu (tedy vlastne obsah root adresare)

    mRoot.parent = nullptr;
    mRoot.next = nullptr;
    mRoot.children = &mRoot_Dev;
    mRoot.isDirectory = true;
    mRoot.driver_idx = NoFilesystemDriver;
    mRoot.name[0] = '\0';

    mRoot_Dev.parent = &mRoot;
    mRoot_Dev.children = nullptr;
    mRoot_Dev.next = &mRoot_Sys;
    mRoot_Dev.isDirectory = true;
    mRoot_Dev.driver_idx = NoFilesystemDriver;
    strncpy(mRoot_Dev.name, "DEV", 4);

    mRoot_Sys.parent = &mRoot;
    mRoot_Sys.children = nullptr;
    mRoot_Sys.next = &mRoot_Mnt;
    mRoot_Sys.isDirectory = true;
    mRoot_Sys.driver_idx = NoFilesystemDriver;
    strncpy(mRoot_Sys.name, "SYS", 4);

    mRoot_Mnt.parent = &mRoot;
    mRoot_Mnt.children = nullptr;
    mRoot_Mnt.next = &mRoot_Proc;
    mRoot_Mnt.isDirectory = true;
    mRoot_Mnt.driver_idx = NoFilesystemDriver;
    strncpy(mRoot_Mnt.name, "MNT", 4);

    mRoot_Proc.parent = &mRoot;
    mRoot_Proc.children = nullptr;
    mRoot_Proc.next = nullptr;
    mRoot_Proc.isDirectory = true;
    mRoot_Proc.driver_idx = NoFilesystemDriver;
    strncpy(mRoot_Proc.name, "PROC", 5);
}

CFilesystem::TFS_Tree_Node* CFilesystem::TFS_Tree_Node::Find_Child(const char* name) {
    TFS_Tree_Node* child = children;

    while (child != nullptr) {
        if (strncmp(child->name, name, MaxFilenameLength) == 0) {
            return child;
        }

        child = child->next;
    }

    return nullptr;
}

void CFilesystem::Initialize() {
    char tmpName[MaxFilenameLength];
    const char* mpPtr;

    int i, j;

    for (i = 0; i < gFS_Drivers_Count; i++) {
        const TFS_Driver* ptr = &gFS_Drivers[i];

        mpPtr = ptr->mountPoint;

        TFS_Tree_Node* node = &mRoot, *tmpNode = nullptr;

        while (mpPtr[0] != '\0') {
            for (j = 0; j < MaxPathLength && mpPtr[j] != '\0'; j++) {
                if (mpPtr[j] == ':' || mpPtr[j] == '/') {
                    break;
                }

                tmpName[j] = mpPtr[j];
            }

            tmpName[j] = '\0';
            
            mpPtr += j;

            // jedna se o konec retezce?
            if (mpPtr[0] != '\0') {
                mpPtr += 1;
            }

            tmpNode = node->Find_Child(tmpName);
            // uzel jsme nasli - pouzijeme ho pro dalsi prohledavani
            if (tmpNode) {
                node = tmpNode;
            // uzel jsme nenasli - vytvorime ho a pouzijeme ho pro dalsi prohledavani
            }
            else {
                tmpNode = sKernelMem.Alloc<TFS_Tree_Node>();
                strncpy(tmpNode->name, tmpName, MaxFilenameLength);
                tmpNode->parent = node;
                tmpNode->children = nullptr;
                tmpNode->driver_idx = NoFilesystemDriver; // zatim - mozna se neco dole zmeni
                tmpNode->isDirectory = true;
                tmpNode->next = node->children;
                node->children = tmpNode;

                node = tmpNode;
            }
        }

        // 'node' obsahuje uzel posledniho clanku mountpointu - tedy vlastni mountpoint

        // mountpoint nesmi byt uz zabrany
        if (node->driver_idx != NoFilesystemDriver) {
            return;
        }

        node->driver_idx = i; // timto predavame veskere manipulace driveru

        // dame driveru vedet, ze jsme ho zaregistrovali
        ptr->driver->On_Register();
    }
}

IFile* CFilesystem::Open(const char* path, NFile_Open_Mode mode, const TEncryption_Request* enc) {
    // bezne otevreni: jen driver, zadny dekorator
    if (!enc) {
        return Open_Plain(path, mode);
    }

    // sifrovane otevreni: sifra a delka klice se overi PRED otevrenim driveru, takze se nic neotevre a neodmitne
    const IRecord_Cipher* cipher = sCipher_Manager.Get_Cipher(enc->suite);
    if (!cipher || enc->key_len != cipher->Info().key_len) {
        return nullptr;
    }

    // #N v ceste je plaintext: k nemu se pricte rezie zaznamu, takze kanal pojme zaznam i s rezii
    const uint32_t overhead = Encrypted_Overhead_Len(cipher->Info());
    char raw_path[MaxPathLength];
    if (!Expand_Size_Suffix(path, overhead, raw_path)) {
        return nullptr;
    }

    IFile* raw = Open_Plain(raw_path, mode);
    if (!raw) {
        return nullptr;
    }

    // typ a kapacita kanalu se overuji az po otevreni (driver je tedy otevren, i kdyz se nakonec odmitne)
    // AAD je identifikator kanalu z PUVODNI cesty (bez #N), takze vsichni otevirajici kanal pouzivaji stejny AAD
    IFile* encrypted = CEncrypted_File::Create(raw, mode, cipher, *enc, path, Channel_Id_Len(path));
    if (!encrypted) {
        // raw soubor patri nam, takze ho uvolnime stejnou cestou jako pri bezne zavreni
        Release_Opened_File(raw);
        return nullptr;
    }

    return encrypted;
}

IFile* CFilesystem::Open_Plain(const char* path, NFile_Open_Mode mode) {
    char tmpName[MaxFilenameLength];
    const char* mpPtr;

    int j;

    mpPtr = path;

    TFS_Tree_Node* node = &mRoot, *tmpNode = nullptr;

    while (mpPtr[0] != '\0') {
        // nazev segmentu se vejde do tmpName i s ukoncovacim '\0'
        for (j = 0; j < MaxFilenameLength - 1 && mpPtr[j] != '\0'; j++) {
            if (mpPtr[j] == ':' || mpPtr[j] == '/') {
                break;
            }

            tmpName[j] = mpPtr[j];
        }

        // segment je delsi nez tmpName - nikdy nemuze odpovidat uzlu stromu, cesta je neplatna
        const bool segment_ended = (mpPtr[j] == '\0' || mpPtr[j] == ':' || mpPtr[j] == '/');
        if (!segment_ended) {
            return nullptr;
        }

        tmpName[j] = '\0';
        
        mpPtr += j;

        // jedna se o konec retezce?
        if (mpPtr[0] != '\0') {
            mpPtr += 1;
        }

        tmpNode = node->Find_Child(tmpName);

        // uzel neexistuje -> soubor neexistuje
        if (!tmpNode) {
            return nullptr;
        }

        node = tmpNode;

        if (tmpNode->driver_idx != NoFilesystemDriver) {
            return gFS_Drivers[tmpNode->driver_idx].driver->Open_File(mpPtr, mode);
        } else if (!tmpNode->isDirectory) {
            break;
        }
    }

    // zadny filesystem se tohoto uzlu "neujal" -> soubor neexistuje
    return nullptr;
}

bool CFilesystem::Release_Opened_File(IFile* file) {
    if (!file) {
        return false;
    }

    // vlastnictvi zjistime PRED Close(), aby se po smazani necetl uz neplatny objekt
    const bool owned_by_handle = file->Is_Owned_By_Handle();

    const bool closed = file->Close();

    // sdilene objekty (pooly) se nemazou, jejich zivotnost resi spravce zdroju
    if (owned_by_handle) {
        delete file;
    }

    return closed;
}

void IFile::Wait_Enqueue_Current() {
    spinlock_lock(&mWait_Lock);

    TWaiting_Task* task = new TWaiting_Task;
    task->pid = sProcessMgr.Get_Current_Process()->pid;
    task->prev = nullptr;
    task->next = nullptr;

    if (!mWaiting_Tasks) {
        mWaiting_Tasks = task;
    } else {
        mWaiting_Tasks->prev = task;
        task->next = mWaiting_Tasks;
        mWaiting_Tasks = task;
    }

    spinlock_unlock(&mWait_Lock);
}

bool IFile::Wait_Dequeue_Process(uint32_t pid) {
    spinlock_lock(&mWait_Lock);

    TWaiting_Task* itr = mWaiting_Tasks;
    bool found = false;

    while (itr) {
        if (itr->pid == pid) {
            found = true;

            if (itr->prev) {
                itr->prev->next = itr->next;
            } else {
                mWaiting_Tasks = itr->next;
            }

            if (itr->next) {
                itr->next->prev = itr->prev;
            }

            delete itr;
            break;
        }
        itr = itr->next;
    }

    spinlock_unlock(&mWait_Lock);
    return found;
}

uint32_t IFile::Notify(uint32_t count) {

    spinlock_lock(&mWait_Lock);

    TWaiting_Task* tmp;
    TWaiting_Task* itr = mWaiting_Tasks;
    while (itr && itr->next) {
        itr = itr->next;
    }

    uint32_t notified_count = 0;
    while (itr && notified_count < count) {
        sProcessMgr.Notify_Process(itr->pid, this);

        tmp = itr;

        itr = itr->prev;
        delete tmp;
        notified_count++;

        if (itr) {
            itr->next = nullptr;
        } else {
            mWaiting_Tasks = nullptr;
            break;
        }
    }

    spinlock_unlock(&mWait_Lock);

    return notified_count;
}
