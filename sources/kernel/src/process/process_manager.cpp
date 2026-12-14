#include <process/process_manager.h>
#include <process/resource_manager.h>
#include <process/elf_loader.h>

#include <memory/kernel_heap.h>
#include <memory/pages.h>
#include <memory/memmap.h>
#include <memory/mmu.h>
#include <memory/pt_alloc.h>

#include <fs/filesystem.h>

#include <cipher/cipher_utils.h>

#include <drivers/uart.h>
#include <drivers/timer.h>

// "importovane" funkce z asm
extern "C" {
    void user_process_bootstrap();
    void system_process_bootstrap();
    void context_switch(TCPU_Context* ctx_to, TCPU_Context* ctx_from);
    void context_switch_first(TCPU_Context* ctx_to, TCPU_Context* ctx_from);
};

CProcess_Manager sProcessMgr;

CProcess_Manager::CProcess_Manager()
    : mLast_PID(0), mProcess_List_Head(nullptr), mCurrent_Task_Node(nullptr) {
    //mSchedule_Fnc = &CProcess_Manager::Schedule_RR;
    mSchedule_Fnc = &CProcess_Manager::Schedule_EDF;
}

TTask_Struct* CProcess_Manager::Get_Current_Process() const {
    return mCurrent_Task_Node ? mCurrent_Task_Node->task : nullptr;
}

TTask_Struct* CProcess_Manager::Get_Process_By_PID(uint32_t pid) const {
    CProcess_List_Node* node = mProcess_List_Head;
    while (node != nullptr) {
        if (node->task->pid == pid) {
            return node->task;
        }

        node = node->next;
    }

    return nullptr;
}

void CProcess_Manager::Block_Current_Process() {
    TTask_Struct* cur = Get_Current_Process();

    cur->state = NTask_State::Blocked;

    // TODO: doopravdy to takto chceme?
    //if (cur->notified_deadline != Deadline_Unchanged)
    //    cur->deadline = Indefinite;

    Schedule();
}

bool CProcess_Manager::Notify_Process(uint32_t pid, IFile* notifier_file) {
    TTask_Struct* task = Get_Process_By_PID(pid);
    if (!task || task->state != NTask_State::Blocked) {
        return false;
    }

    // pokud task ceka pomoci WaitAll na vice souboru, je treba ulozit, ze ktereho souboru prisla notifikace
    if (task->is_multi_file_wait) {
        for (uint32_t i = 0; i < Max_Process_Opened_Files; i++) {
            // bereme jen handly z aktualni WaitAll sady a porovnavame surove objekty (dekorator ma jinou adresu nez kanal, ktery notifikuje)
            const bool in_wait_set = (task->multi_wait_fd_bitmap & (1u << i)) != 0;
            IFile* opened = task->opened_files[i];

            if (in_wait_set && opened && opened->Get_Raw() == notifier_file) {
                task->multi_wait_ready_fd = i;
                break;
            }
        }
    }

    return Notify_Process(task);
}

bool CProcess_Manager::Notify_Process(TTask_Struct* proc) {
    if (!proc) {
        return false;
    }

    // ve slozitejsich planovacich by tady mohl byt treba i presun do jine fronty procesu, apod.
    proc->state = NTask_State::Runnable;

    // pokud byla nastavena "budouci" deadline, nastavime skutecnou deadline
    if (proc->notified_deadline != Deadline_Unchanged) {
        proc->deadline = sTimer.Get_Tick_Count() + proc->notified_deadline;
    }
    // pozor: tady nesmime mazat budouci deadline - co kdyby byl proces probuzen falesne? (stolen wakeup)
    //        v kernelu by se to sice stavat uplne nemelo, ale co kdybychom se nekde upsali

    return true;
}

uint32_t CProcess_Manager::Create_Process(unsigned char* elf_file_data, unsigned int elf_file_length, bool is_system) {
    CProcess_List_Node* procnode = sKernelMem.Alloc<CProcess_List_Node>();

    procnode->next = mProcess_List_Head;
    procnode->prev = nullptr;
    mProcess_List_Head->prev = procnode;
    mProcess_List_Head = procnode;

    if (!mCurrent_Task_Node) {
        mCurrent_Task_Node = procnode;
    }

    procnode->task = sKernelMem.Alloc<TTask_Struct>();

    auto* task = procnode->task;

    task->pid = ++mLast_PID;
    task->sched_static_priority = 5;    // TODO: pro ted je to jen hardcoded hodnota, do budoucna urcite bude nutne dovolit specifikovat
    task->sched_counter = task->sched_static_priority;
    task->state = NTask_State::New;
    task->deadline = Indefinite; // task si zatim nestanovil deadline, udela to az to bude aktualni v deadline syscallu
    task->notified_deadline = Indefinite;
    task->page_count = 0;

    // lr = co zacit vykonavat po bootstrapu, 0x8000 je misto, kam je relokovany v kazde nasi binarce symbol _start, tedy vstupni bod programu
    //task->cpu_context.lr = 0x8000;
    // nyni mame ale implementovany i ELF loader, takze po nacteni ELF souboru lze vycist, kde je vlastne vstupni bod programu

    // pc = "aktualni" kod k provadeni, tedy bootstrap procesu v jadre - lisi se fakticky jen tim, zda je do CPSR vlozen rezim uzivatelsky nebo systemovy,
    // ale teoreticky muzeme chtit pridat jeste dalsi veci specificke pro nejaky z rezimu
    task->cpu_context.pc = is_system ? reinterpret_cast<unsigned long>(&system_process_bootstrap) : reinterpret_cast<unsigned long>(&user_process_bootstrap);
    // sp = zasobnik, vzdy je relokovany na nejakou fixni pamet, pro nas je jednoduche volit ho o velikosti 1MB
    // pozn. zasobnik roste na druhou stranu, takze musime SP nastavit na konec stranky
    task->cpu_context.sp = mem::User_Stack_Base + mem::PageSize;

    // alokujeme stranku pro kod a pro zasobnik
    uint32_t code_page_phys = static_cast<unsigned long>(sPage_Manager.Alloc_Page()) - mem::MemoryVirtualBase;
    uint32_t stack_page_phys = static_cast<unsigned long>(sPage_Manager.Alloc_Page()) - mem::MemoryVirtualBase;
    task->page_count += 2;
    
    // alokujeme tabulku stranek procesu z poolu
    uint32_t* pt = sPT_Alloc.Alloc();

    // zkopirujeme zakladni kernelovou tabulku - to proto, aby zustalo mapovani 0xFxxxxxxx a 0xCxxxxxxx adres (kod a data) a mohli jsme vykonavat
    // napr. obsluhu systemoveho volani beze zmeny adresniho prostoru
    // pozn.: tohle kopirovani se da odbourat korektnim pouzitim TTBR1 - pak by TTBR1 prekladal vse napr. od 0x8xxxxxxx vyse a TTBR0 by zustal pro spodni cast adr. rozsahu
    //        pro jednoduchost ted nechme takto, dvojice bazovych registru pro tabulky stranek jsou spise specialita ARMu a pribuznych procesoru
    copy_kernel_page_table_to(pt);

    // namapujeme kodovou stranku na zacatek virtualni pameti
    map_memory(pt, code_page_phys, mem::User_Code_Base);
    // namapujeme zasobnik na 0x90000000
    map_memory(pt, stack_page_phys, mem::User_Stack_Base);

    // nakopirujeme kod do kodove stranky, vysledkem nacitani je i PC vstupniho bodu procesu
    const uint32_t elf_pc = CELF_Loader::Load_ELF32_Image(elf_file_data, reinterpret_cast<unsigned char*>(code_page_phys) + mem::MemoryVirtualBase, mem::PageSize);
    if (elf_pc == CELF_Loader::Invalid_Entry_Point) {
        // pokud se nepodarilo nacteni, uvolnime alokovane zdroje a vratime chybu
        sPT_Alloc.Free(pt);
        sPage_Manager.Free_Page(code_page_phys + mem::MemoryVirtualBase);
        sPage_Manager.Free_Page(stack_page_phys + mem::MemoryVirtualBase);
        sKernelMem.Free(procnode->task);
        sKernelMem.Free(procnode);
        return Invalid_PID;
    }

    // nastavime PC procesu na vstupni bod programu, ktery jsme nacetli z ELF souboru
    task->cpu_context.lr = elf_pc;

    // nastavime ulozene TTBR0 procesu - tady musi byt fyzicka adresa, proto odecitame bazi (vsechny fyzicke adresy jsou v kernelovem modu mapovany na "0xC0000000 + offset")
    task->cpu_context.ttbr0 = (reinterpret_cast<unsigned long>(pt) - mem::MemoryVirtualBase)
        | TTBR_Flags::Inner_Cacheable
        | TTBR_Flags::Shared;

    for (uint32_t i = 0; i < Max_Process_Opened_Files; i++) {
        task->opened_files[i] = nullptr;
    }

    return task->pid;
}

void CProcess_Manager::Schedule() {

    // projdeme vsechny uspane (sleep) procesy, zda je na case je vzbudit
    {
        CProcess_List_Node* node = mProcess_List_Head;
        while (node) {
            if (node->task->state == NTask_State::Interruptable_Sleep) {
                if (node->task->sleep_timer != Indefinite && node->task->sleep_timer <= sTimer.Get_Tick_Count()) {
                    Notify_Process(node->task);
                }
            }

            node = node->next;
        }
    }

    // invokujeme skutecny planovac
    CProcess_List_Node* next = (this->*mSchedule_Fnc)();
    if (!next) {
        return;
    }

    // tady bychom jeste meli osetrit nejakou hranicni situaci, kdy by nebylo co naplanovat - to se sice nesmi stat a byla by to chyba programatora kernelu,
    // ale kdyby k tomu doslo, obtizne by se to diagnostikovalo

    // planovac usoudil, ze ma byt naplanovany proces, ktery zrovna ma CPU pro sebe - nemusime nic menit
    if (next == mCurrent_Task_Node) {
        return;
    }

    Switch_To(next);
}

void CProcess_Manager::Switch_To(CProcess_List_Node* node) {
    // pokud je stavajici proces ve stavu Running (muze teoreticky byt jeste Blocked), vratime ho do stavu Runnable
    // Blocked prehazovat nebudeme ze zjevnych duvodu
    if (mCurrent_Task_Node->task->state == NTask_State::Running) {
        mCurrent_Task_Node->task->state = NTask_State::Runnable;
    }

    // projistotu vynulujeme prideleny pocet casovych kvant
    mCurrent_Task_Node->task->sched_counter = 0;

    TCPU_Context* old = &mCurrent_Task_Node->task->cpu_context;
    bool is_first_time = (node->task->state == NTask_State::New);

    // prehodime na novy proces, pridelime casova kvanta a nastavime proces do stavu Running
    mCurrent_Task_Node = node;
    mCurrent_Task_Node->task->sched_counter = mCurrent_Task_Node->task->sched_static_priority;
    mCurrent_Task_Node->task->state = NTask_State::Running;

    // pokud je to poprve, co je proces planovany, musime to vzit jeste pres malou odbocku ("bootstrap")
    if (is_first_time) {
        context_switch_first(&node->task->cpu_context, old);
    } else {
        context_switch(&node->task->cpu_context, old);
    }
}

uint32_t CProcess_Manager::Find_Free_Slot_Current() {
    TTask_Struct* current = Get_Current_Process();
    if (!current) {
        return Invalid_Handle;
    }

    for (uint32_t i = 0; i < Max_Process_Opened_Files; i++) {
        if (current->opened_files[i] == nullptr) {
            return i;
        }
    }

    return Invalid_Handle;
}

bool CProcess_Manager::Unmap_File_Current(uint32_t handle) {
    TTask_Struct* current = Get_Current_Process();
    if (!current || handle >= Max_Process_Opened_Files) {
        return false;
    }

    if (!current->opened_files[handle]) {
        return false;
    }

    current->opened_files[handle] = nullptr;
    return true;
}

void CProcess_Manager::Close_All_Files(TTask_Struct* task) {
    if (!task) {
        return;
    }

    for (uint32_t i = 0; i < Max_Process_Opened_Files; i++) {
        if (task->opened_files[i]) {
            IFile* file = task->opened_files[i];
            task->opened_files[i] = nullptr;
            sFilesystem.Release_Opened_File(file);
        }
    }
}

void CProcess_Manager::Handle_Process_SWI(NSWI_Process_Service svc_idx, uint32_t r0, uint32_t r1, uint32_t r2, TSWI_Result& target) {

    // TODO: signalizace chyby
    if (!mCurrent_Task_Node) {
        return;
    }

    switch (svc_idx) {
        case NSWI_Process_Service::Get_PID:
            target.r0 = mCurrent_Task_Node->task->pid;
            break;
        case NSWI_Process_Service::Terminate:
            mCurrent_Task_Node->task->sched_counter = 1;
            mCurrent_Task_Node->task->state = NTask_State::Zombie;
            mCurrent_Task_Node->task->exit_code = r0;
            Close_All_Files(mCurrent_Task_Node->task);
            Schedule();
            break;
        case NSWI_Process_Service::Yield:
            Schedule();
            break;
        case NSWI_Process_Service::Sleep:
            mCurrent_Task_Node->task->sched_counter = 1;
            mCurrent_Task_Node->task->state = NTask_State::Interruptable_Sleep;
            mCurrent_Task_Node->task->notified_deadline = r1;
            mCurrent_Task_Node->task->sleep_timer =  ( (r0 == Indefinite) ? r0 : sTimer.Get_Tick_Count() + r0 );
            Schedule();
            break;
        case NSWI_Process_Service::Get_Sched_Info:
            Get_Scheduler_Info(static_cast<NGet_Sched_Info_Type>(r0), reinterpret_cast<void*>(r1));
            break;
        case NSWI_Process_Service::Deadline: {
            NDeadline_Subservice dtype = static_cast<NDeadline_Subservice>(r0);
            uint32_t* r1ptr = reinterpret_cast<uint32_t*>(r1);
            switch (dtype) {
                case NDeadline_Subservice::Set_Relative:
                    mCurrent_Task_Node->task->deadline = ((*r1ptr == Indefinite) ? Indefinite : (sTimer.Get_Tick_Count() + *r1ptr));
                    mCurrent_Task_Node->task->notified_deadline = Indefinite;
                    break;
                case NDeadline_Subservice::Get_Remaining:
                    // TODO: co kdybychom prosvihli deadline?
                    *r1ptr = (mCurrent_Task_Node->task->deadline == Indefinite) ? Indefinite : mCurrent_Task_Node->task->deadline - sTimer.Get_Tick_Count();
                    break;
            }
            break;
        }
    }
}

// Zkopiruje bajty z pameti uzivatele do jadra; rozsah musi byt uz overeny (Is_User_Range), bajty se kopiruji jeden po druhem kvuli zarovnani
static void Copy_From_User(const uint8_t* user_src, uint8_t* kernel_dst, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        kernel_dst[i] = user_src[i];
    }
}

// Zkopiruje retezec (cestu) z pameti uzivatele do jadra; kazdy bajt se overi, ukoncovaci nula musi byt v prvnich max_len bajtech
static bool Copy_User_Path(uint32_t user_path, char* path, uint32_t max_len) {
    for (uint32_t i = 0; i < max_len; i++) {
        const uint32_t addr = user_path + i;

        // addr < user_path znamena preteceni pres konec adresoveho prostoru
        if (addr < user_path || !mem::Is_User_Range(addr, 1)) {
            return false;
        }

        path[i] = *reinterpret_cast<const char*>(addr);
        if (path[i] == '\0') {
            return true;
        }
    }

    // ukoncovaci nula se nevesla do max_len bajtu
    return false;
}

// Zkopiruje a overi parametry sifrovaneho otevreni z r2; encrypted = false znamena bezne otevreni (r2 = 0 nebo mode None)
// Klic se kopiruje do request; volajici ho po pouziti vynuluje (i kdyz tato funkce selze)
static bool Copy_And_Validate_Encryption_Params(uint32_t user_params, TEncryption_Request& request, bool& encrypted) {
    encrypted = false;

    // r2 = 0 je bezne otevreni (stare volani bez parametru)
    if (user_params == 0) {
        return true;
    }

    if (!mem::Is_User_Range(user_params, sizeof(TEncryption_Params))) {
        return false;
    }

    TEncryption_Params params;
    Copy_From_User(reinterpret_cast<const uint8_t*>(user_params), reinterpret_cast<uint8_t*>(&params), sizeof(TEncryption_Params));

    if (params.mode == NEncryption_Mode::None) {
        return true;
    }

    if (params.mode != NEncryption_Mode::Encrypted) {
        return false;
    }

    // klic musi mit rozumnou delku a jeho rozsah musi lezet v pameti uzivatele (delka se overuje driv, nez se pouzije)
    const bool key_len_ok = (params.key_len >= 1) && (params.key_len <= Encryption_Max_Key_Len);
    if (!key_len_ok) {
        return false;
    }

    if (!mem::Is_User_Range(reinterpret_cast<uint32_t>(params.key), params.key_len)) {
        return false;
    }

    request.suite = params.suite;
    request.key_len = params.key_len;
    Copy_From_User(params.key, request.key, params.key_len);

    encrypted = true;
    return true;
}

// Otevre soubor pro proces; pri sifrovanem otevreni predava dekoratoru kopii klice, ktera se na konci vzdy vynuluje
static IFile* Open_File_With_Params(const char* path, NFile_Open_Mode mode, uint32_t user_params) {
    TEncryption_Request request;
    bool encrypted = false;

    const bool params_ok = Copy_And_Validate_Encryption_Params(user_params, request, encrypted);

    IFile* file = nullptr;
    if (params_ok) {
        file = sFilesystem.Open(path, mode, encrypted ? &request : nullptr);
    }

    // jediny vystupni bod: klic z jadra se vynuluje na vsech cestach (uspech, chyba parametru, chyba otevreni)
    Secure_Zero(&request, sizeof(request));

    return file;
}

void CProcess_Manager::Handle_Filesystem_SWI(NSWI_Filesystem_Service svc_idx, uint32_t r0, uint32_t r1, uint32_t r2, TSWI_Result& target) {

    // TODO: signalizace chyby
    if (!mCurrent_Task_Node) {
        return;
    }

    switch (svc_idx) {
        case NSWI_Filesystem_Service::Open: {
            target.r0 = Invalid_Handle;

            // nejdriv overime volny slot - soubor se bez nej neotevira, takze neni co vracet zpet
            const uint32_t slot = Find_Free_Slot_Current();
            if (slot == Invalid_Handle) {
                return;
            }

            // cesta se kopiruje do jadra (overeny rozsah, ukoncena nulou); r2 jsou volitelne parametry sifrovani
            char path[MaxPathLength];
            if (!Copy_User_Path(r0, path, MaxPathLength)) {
                return;
            }

            IFile* f = Open_File_With_Params(path, static_cast<NFile_Open_Mode>(r1), r2);
            if (!f) {
                return;
            }

            // slot jsme ziskali vyse a mezi tim se neplanuje, takze je stale volny
            Get_Current_Process()->opened_files[slot] = f;
            target.r0 = slot;
            break;
        }
        case NSWI_Filesystem_Service::Read: {
            target.r0 = 0;

            if (r0 >= Max_Process_Opened_Files || !mCurrent_Task_Node->task->opened_files[r0]) {
                return;
            }

            target.r0 = mCurrent_Task_Node->task->opened_files[r0]->Read(reinterpret_cast<char*>(r1), r2);
            break;
        }
        case NSWI_Filesystem_Service::Write: {
            target.r0 = 0;

            if (r0 >= Max_Process_Opened_Files || !mCurrent_Task_Node->task->opened_files[r0]) {
                return;
            }

            target.r0 = mCurrent_Task_Node->task->opened_files[r0]->Write(reinterpret_cast<const char*>(r1), r2);
            break;
        }
        case NSWI_Filesystem_Service::Close: {
            if (r0 >= Max_Process_Opened_Files || !mCurrent_Task_Node->task->opened_files[r0]) {
                return;
            }

            // ukazatel vezmeme z tabulky pred uvolnenim, po Release_Opened_File uz objekt nesmime pouzit
            IFile* file = mCurrent_Task_Node->task->opened_files[r0];
            target.r0 = sFilesystem.Release_Opened_File(file);
            Unmap_File_Current(r0);

            break;
        }
        case NSWI_Filesystem_Service::IOCtl: {
            if (r0 >= Max_Process_Opened_Files || !mCurrent_Task_Node->task->opened_files[r0]) {
                return;
            }

            target.r0 = mCurrent_Task_Node->task->opened_files[r0]->IOCtl(static_cast<NIOCtl_Operation>(r1), reinterpret_cast<void*>(r2));
            break;
        }
        case NSWI_Filesystem_Service::Notify: {
            if (r0 >= Max_Process_Opened_Files || !mCurrent_Task_Node->task->opened_files[r0]) {
                return;
            }

            target.r0 = mCurrent_Task_Node->task->opened_files[r0]->Notify(r1);
            break;
        }
        case NSWI_Filesystem_Service::Wait: {
            if (r0 >= Max_Process_Opened_Files || !mCurrent_Task_Node->task->opened_files[r0]) {
                return;
            }

            mCurrent_Task_Node->task->notified_deadline = r2;

            // nastavme deadline, kdyby Wait nahodou neblokoval
            if (r2 != Deadline_Unchanged) {
                mCurrent_Task_Node->task->deadline = r2;
            }

            target.r0 = mCurrent_Task_Node->task->opened_files[r0]->Wait(r1);

            // v tento moment uz lze "budouci" deadline vymazat, uz je nastavena ve skutecne deadline bud shora nebo z notify kodu
            mCurrent_Task_Node->task->notified_deadline = Deadline_Unchanged;
            break;
        }
        case NSWI_Filesystem_Service::WaitAll:
        {
            Handle_WaitAll_SWI(r0, r1, r2, target);
            break;
        }
    }
}

void CProcess_Manager::Handle_WaitAll_SWI(uint32_t r0, uint32_t r1, uint32_t r2, TSWI_Result &target)
{
    target.r0 = Invalid_Handle;

    uint32_t *handles = reinterpret_cast<uint32_t *>(r0);
    uint32_t handle_count = r1;

    if (handle_count == 0 || handles == nullptr) {
        return;
    }

    TTask_Struct *task = mCurrent_Task_Node->task;

    for (uint32_t i = 0; i < handle_count; i++) {
        if (handles[i] >= Max_Process_Opened_Files || !task->opened_files[handles[i]]) {
            return;
        }
    }

    // nastaveni deadline, kdyby nahodou nejaky soubor už byl ready
    task->notified_deadline = r2;
    if (r2 != Deadline_Unchanged) {
        task->deadline = r2;
    }

    // nejprve zkusime, zda neni nektery ze souboru jiz pripraven - pokud ano, vratime hned jeho handle a nebudeme blokovat process
    for (uint32_t i = 0; i < handle_count; i++) {
        if (task->opened_files[handles[i]]->Try_Wait_All_Reserve(1)) {
            target.r0 = handles[i];
            task->multi_wait_ready_fd = handles[i];
            return;
        }
    }

    // Pokud dosud nebyl zadny soubor pripraven, aktualni process se ke vsem souborum zaregistruje do seznamu cekajicich procesu, a proces se zablokuje
    task->is_multi_file_wait = true;
    task->multi_wait_ready_fd = Invalid_Handle;
    task->multi_wait_fd_bitmap = 0;

    for (uint32_t i = 0; i < handle_count; i++) {
        task->multi_wait_fd_bitmap |= (1 << handles[i]);
        task->opened_files[handles[i]]->Wait_Enqueue_Current();
    }

    bool file_ready = false;
    while (!file_ready) {
        Block_Current_Process();

        // pokusime se po probuzeni ziskat resource od probouzejiciho souboru, a pokud se to povede, smycka skonci
        if (task->multi_wait_ready_fd != Invalid_Handle && task->opened_files[task->multi_wait_ready_fd]->Wait_All_Acquire(1)) {
            // do navratove hodnoty dame handle soubor ktery proces uspesne probudil
            target.r0 = task->multi_wait_ready_fd;
            file_ready = true;

            // Dequeue ze vsech souboru, aby proces nebyl notifikovan znovu
            for (uint32_t i = 0; i < handle_count; i++) {
                task->opened_files[handles[i]]->Wait_Dequeue_Process(task->pid);
            }
        } else {
            // resource jsme neziskali - mozna doslo k falesnemu probuzeni, nebo nas nekdo jiny probudil
            task->multi_wait_ready_fd = Invalid_Handle;
        }
        //  pokud resource nebyl po probuzeni ziskan - zablokuj se znovu
    }

    // cleanup
    task->is_multi_file_wait = false;
    task->multi_wait_fd_bitmap = 0;

    // v tento moment uz lze "budouci" deadline vymazat, uz je nastavena ve skutecne deadline bud shora nebo z notify kodu
    task->notified_deadline = Deadline_Unchanged;
}

bool CProcess_Manager::Get_Scheduler_Info(NGet_Sched_Info_Type type, void* target) {
    if (!target) {
        return false;
    }

    switch (type) {
        case NGet_Sched_Info_Type::Active_Process_Count: {
            CProcess_List_Node* node = mProcess_List_Head;
            uint32_t procCnt = 0;
            while (node) {
                if (node->task->state == NTask_State::Running || node->task->state == NTask_State::Runnable) {
                    procCnt++;
                }

                node = node->next;
            }

            *reinterpret_cast<uint32_t*>(target) = procCnt;
            break;
        }
        case NGet_Sched_Info_Type::Tick_Count: {
            *reinterpret_cast<uint32_t*>(target) = sTimer.Get_Tick_Count();
            break;
        }
        case NGet_Sched_Info_Type::Process_Summary: {
            CProcess_List_Node* node = mProcess_List_Head;
            uint32_t procCnt = 0;

            CProcess_Summary_Info *sum = reinterpret_cast<CProcess_Summary_Info*>(target);
            bzero(sum, sizeof(CProcess_Summary_Info));

            while (node) {
                switch (node->task->state) {
                    case NTask_State::Running:
                    case NTask_State::Runnable:
                        sum->running++;
                        break;
                    case NTask_State::Blocked:
                    case NTask_State::Interruptable_Sleep:
                        sum->blocked++;
                        break;
                    case NTask_State::Zombie:
                        sum->zombie++;
                        break;
                    default:
                        break;
                }

                sum->total++;
                node = node->next;
            }
            break;
        }
        default:
            return false;
    }

    return true;
}

uint32_t CProcess_Manager::Get_Page_Count() {
    CProcess_List_Node* node = mProcess_List_Head;
    uint32_t c = 0;
    while (node != nullptr) {
        c += node->task->page_count;
        node = node->next;
    }

    return c;
}

uint32_t CProcess_Manager::Get_File_Count() {
    CProcess_List_Node* node = mProcess_List_Head;
    uint32_t c = 0;
    while (node != nullptr) {
        for (int i = 0; i < Max_Process_Opened_Files; i++) {
            if (node->task->opened_files[i] != nullptr) c++;
        }
        node = node->next;
    }

    return c;
}
