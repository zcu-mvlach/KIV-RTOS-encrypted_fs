#pragma once

#include <hal/intdef.h>
#include <process/swi.h>
#include <process/spinlock.h>
#include <fs/encryption_params.h>

constexpr const uint32_t MaxFSDriverNameLength = 16;

constexpr const uint32_t MaxFilenameLength = 16;

constexpr const uint32_t MaxPathLength = 128;

constexpr const uint32_t NoFilesystemDriver = static_cast<uint32_t>(-1);

constexpr const uint32_t NotifyAll = static_cast<uint32_t>(-1);

enum class NFile_Type_Major {
    Unspecified     = 0, // unspecified by implementor
    Character       = 1, // memory-only character file
    Mutex           = 2, // mutex virtual file
    Semaphore       = 3, // semaphore virtual file
    Condition_Var   = 4, // podminkova promenna
    Pipe            = 5, // roura
    Broadcast       = 6, // broadcast channel
};

enum class NFile_Open_Mode {
    Read_Only,              // jen pro cteni
    Write_Only,             // jen pro zapis
    Read_Write,             // cteni i zapis
};

/*
 * Format cest bude nasledujici (abychom se trochu lisili od *nix a Windows):
 *
 * ROOTNODE:dir/dir/dir/.../file
 * 
 * ROOTNODE je identifikator kategorie souboru, napr. DEV (zarizeni - fyzicka i logicka), SYS (nastaveni, konfigurace), MNT (pripojene fyzicke pameti, napr. SD karta)
 *          - odpovida vlastne polozkam korenoveho adresare VFS (napr. z Linuxu), jen ho natvrdo definujeme pro minimalizaci dynamickych alokaci
 * dir - identifikator adresare, zanoreni libovolne, muze obsahovat pouze znaky 0-9a-zA-Z, pomlcku, tecku a podtrzitko, max. 16 znaku
 * file - identifikator souboru, muze obsahovat jen znaky viz vyse, max. 16 znaku
 * 
 * priklad: DEV:gpio/12, DEV:uart0, MNT:sd/config.txt
 */

class IFile {
    private:
        const NFile_Type_Major mType;

        struct TWaiting_Task {
            uint32_t pid;
            TWaiting_Task* next;
            TWaiting_Task* prev;
        };

        TWaiting_Task* mWaiting_Tasks = nullptr;

        spinlock_t mWait_Lock;

    public:
        IFile(NFile_Type_Major type) : mType(type) {
            spinlock_init(&mWait_Lock);
        };
        virtual ~IFile() = default;

        // cte ze souboru do bufferu, num je velikost bufferu (maximalni pocet bytu k precteni); vraci skutecne precteny pocet znaku
        virtual uint32_t Read(char* buffer, uint32_t num) { return 0; };
        // zapise z bufferu do souboru, num je velikost bufferu (maximalni pocet bytu k zapsani); vraci skutecne zapsany pocet znaku
        virtual uint32_t Write(const char* buffer, uint32_t num) { return 0; };
        // zavre soubor a uvolni jeho vlastni prostredky, v souladu s danym typem souboru; objekt NESMI smazat sam sebe (mazani resi CFilesystem::Release_Opened_File)
        virtual bool Close() { return true; };
        // vrati skutecny objekt transportu za timto souborem (dekorator vraci vnitrni soubor); pouziva se pro porovnani pri notifikaci
        virtual IFile* Get_Raw() { return this; };
        // true, pokud je objekt vlastnen jednim otevrenim (per-open objekt na heapu) a ma se po zavreni smazat; sdilene objekty z poolu vraci false
        virtual bool Is_Owned_By_Handle() const { return false; };
        // nejvetsi jednotlivy zapis v bajtech; 0 = kapacita neni znama, takze sifrovani neni mozne (dekorator odmitne otevreni)
        virtual uint32_t Get_Capacity() const { return 0; };
        // true, pokud jedno Read vrati presne jeden cely Write (zpravu); proudove objekty (roura, UART) vraceji false
        virtual bool Preserves_Message_Boundaries() const { return false; };
        // zahodi vsechna jeste neprectena data; true, pokud se to podarilo (soubor bez tohoto zustava po rozbiti proudu rozbity)
        virtual bool Discard_Unread() { return false; };
        // zmeni nastaveni/ziska nastaveni souvisejici s danym souborem; ctlptr je vzdy specificka prepravka pro typ souboru
        virtual bool IOCtl(NIOCtl_Operation dir, void* ctlptr) { return false; };
        // vycka na udalost nad timto souborem (specificke pro danou implementaci)
        virtual bool Wait(uint32_t count) { return true; };
        // pokusi se ziskat resource bez blokovani; vraci true pokud se podarilo ziskat resource, false s pripravou na cekani pokud ne
        virtual bool Try_Wait_All_Reserve(uint32_t count) { return false; };
        // ziska resource po notifikaci (je pouzito po notikaci z Wait_All volani)
        virtual bool Wait_All_Acquire(uint32_t count) { return true; };

        // notifikuje <count> cekajici nad timto souborem (pokud nejaky cekajici je)
        virtual uint32_t Notify(uint32_t count);

        virtual void Wait_Enqueue_Current();
        // odstraneni zadaneho procesu ze seznamu cekajicich bez probouzeni
        virtual bool Wait_Dequeue_Process(uint32_t pid);

        // zjisti typ souboru
        NFile_Type_Major Get_File_Type() const { return mType; };

        // TODO: seek, atd...
};

class IFilesystem_Driver {
    public:
        // vola se v momente, kdy se inicializuje souborovy system
        virtual void On_Register() = 0;
        // otevre soubor
        virtual IFile* Open_File(const char* path, NFile_Open_Mode mode) = 0;
};

class CFilesystem {
    private:
        // uzel filesystemu, ktery neni spravovan zadnym FS driverem
        struct TFS_Tree_Node {
            char name[MaxFilenameLength];

            bool isDirectory = false;

            uint32_t driver_idx = NoFilesystemDriver;

            // ukazatel na rodicovsky zaznam, nullptr pokud neni
            TFS_Tree_Node* parent;
            // ukazatel na potomky, nullptr pokud neni
            TFS_Tree_Node* children;

            // ukazatel na dalsi zaznam v adresari, nullptr pokud neni
            TFS_Tree_Node* next;

            TFS_Tree_Node* Find_Child(const char* name);
        };

        // struktura FS driveru
        struct TFS_Driver {
            // nazev driveru (pro interni ucely)
            char name[MaxFSDriverNameLength];
            // mountpoint - delame trochu hybrid fstab/mtab, vsechno budeme mountovat predem
            const char* mountPoint;
            // ukazatel na driver
            IFilesystem_Driver* driver;
        };

        // tabulka driveru
        static const TFS_Driver gFS_Drivers[];
        // pocet driveru v tabulce
        static const uint32_t gFS_Drivers_Count;

    private:
        TFS_Tree_Node mRoot;

        // ROOTNODE instance
        TFS_Tree_Node mRoot_Dev;
        TFS_Tree_Node mRoot_Sys;
        TFS_Tree_Node mRoot_Mnt;
        TFS_Tree_Node mRoot_Proc;

        // otevre soubor pres FS drivery bez sifrovani (cesta uz musi byt overena a zkopirovana)
        IFile* Open_Plain(const char* path, NFile_Open_Mode mode);

    public:
        CFilesystem();

        // inicializuje souborovy system, pripoji vsechny "svazky" a drivery
        void Initialize();

        // otevre soubor (nebo deleguje otevreni do FS driveru); enc = nullptr znamena bezne otevreni,
        // jinak se soubor obali dekoratorem CEncrypted_File (kontroly klice jsou pred otevrenim driveru)
        IFile* Open(const char* path, NFile_Open_Mode mode, const TEncryption_Request* enc = nullptr);

        // zavre soubor a smaze ho, pokud je vlastnen handlem; jediny povoleny zpusob uvolneni otevreneho souboru
        // @param file soubor, ktery se uvolnuje (nullptr je bezpecny)
        // @return vysledek Close(), false pro nullptr
        bool Release_Opened_File(IFile* file);
};

extern CFilesystem sFilesystem;
