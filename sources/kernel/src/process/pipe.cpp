#include <process/pipe.h>
#include <memory/kernel_heap.h>
#include <process/process_manager.h>
#include <process/resource_manager.h>

CPipe::CPipe()
    : IFile(NFile_Type_Major::Pipe) {
    //
}

CPipe::~CPipe() {
    //
}

void CPipe::Reset(uint32_t size) {
    // kurzory se musi vynulovat, jinak by znovu pouzita roura zacinala uprostred bufferu
    mRead_Cur = 0;
    mWrite_Cur = 0;

    if (mSem_Free) {
        delete mSem_Free;
        mSem_Free = nullptr;
    }

    if (mSem_Busy) {
        delete mSem_Busy;
        mSem_Busy = nullptr;
    }

    if (mBuffer) {
        sKernelMem.Free(mBuffer);
        mBuffer = nullptr;
    }

    // pokud jsme prave alokovani, alokujeme semafory a buffer
    if (size > 0) {
        mSem_Free = new CSemaphore;
        mSem_Free->Reset(size, size);

        mSem_Busy = new CSemaphore;
        mSem_Busy->Reset(size, 0);

        mBuffer = reinterpret_cast<char*>(sKernelMem.Alloc(sizeof(char) * size));

        spinlock_init(&mBuffer_Lock);
    }
}

uint32_t CPipe::Get_Capacity() const {
    // bez semaforu roura neni alokovana (Reset(0)), takze kapacita je 0
    if (!mSem_Free) {
        return 0;
    }

    return mSem_Free->Get_Max_Count();
}

uint32_t CPipe::Read(char* buffer, uint32_t num) {
    // nulove cteni se nemusi cekat a neni co kopirovat; nealokovana roura nema data
    if (num == 0 || !mSem_Busy || !mBuffer) {
        return 0;
    }

    // pockame az bude k dispozici alespon jeden prostredek (num je maximalni pocet, ktery chceme cist)
    mSem_Busy->Wait(1);

    // kriticka sekce
    spinlock_lock(&mBuffer_Lock);

    const uint32_t available = mSem_Busy->Get_Current_Count() + 1; // +1 protoze jsme uz jeden prostredek ziskali vyse
    const uint32_t requesting = (num > available) ? available : num; // vyzadame si jen tolik, kolik je skutecne k dispozici

    // -1 protoze jsme uz jeden prostredek ziskali vyse - vime, ze tam tyto prostredky jsou, toto volani tedy neblokuje
    mSem_Busy->Wait(requesting - 1);

    for (uint32_t i = 0; i < requesting; i++) {
        buffer[i] = mBuffer[mRead_Cur++];

        if (mRead_Cur >= mSem_Busy->Get_Max_Count()) {
            mRead_Cur = 0;
        }
    }

    spinlock_unlock(&mBuffer_Lock);

    // notifikujeme producenty
    mSem_Free->Notify(requesting);

    return requesting;
}

uint32_t CPipe::Write(const char* buffer, uint32_t num) {
    // nulovy zapis nic nedela; zapis vetsi nez kapacita by cekal navzdy (nikdy se neuvolni dost mista), takze se odmitne hned
    if (num == 0 || !mSem_Free || !mBuffer) {
        return 0;
    }

    if (num > Get_Capacity()) {
        return 0;
    }

    // pockame az bude tolik mista k dispozici
    mSem_Free->Wait(num);

    // kriticka sekce
    spinlock_lock(&mBuffer_Lock);

    for (uint32_t i = 0; i < num; i++) {
        mBuffer[mWrite_Cur++] = buffer[i];

        if (mWrite_Cur >= mSem_Busy->Get_Max_Count()) {
            mWrite_Cur = 0;
        }
    }

    spinlock_unlock(&mBuffer_Lock);

    // notifikujeme konzumenty
    mSem_Busy->Notify(num);

    Notify(num);

    return num;
}

bool CPipe::Discard_Unread() {
    // nealokovana roura nema buffer ani semafory, takze neni co zahodit
    if (!mSem_Busy || !mBuffer) {
        return false;
    }

    const uint32_t capacity = mSem_Busy->Get_Max_Count();

    spinlock_lock(&mBuffer_Lock);

    // vsechno, co je v roure, se zahodi; Wait(n) s n <= pocet dostupnych nikdy neblokuje
    const uint32_t discarded = mSem_Busy->Get_Current_Count();
    if (discarded > 0) {
        mSem_Busy->Wait(discarded);
        mRead_Cur = (mRead_Cur + discarded) % capacity;
    }

    spinlock_unlock(&mBuffer_Lock);

    // uvolnene misto probudi blokovane zapisovace; kdyz nic nebylo, neni co notifikovat
    if (discarded > 0) {
        mSem_Free->Notify(discarded);
    }

    return true;
}

bool CPipe::Close() {
    sProcess_Resource_Manager.Free_Pipe(this);

    return true;
}

bool CPipe::Wait(uint32_t count) {
    spinlock_lock(&mBuffer_Lock);

    if (mSem_Busy->Get_Current_Count() >= count) {
        spinlock_unlock(&mBuffer_Lock);
        return true;
    }

    Wait_Enqueue_Current();

    spinlock_unlock(&mBuffer_Lock);

    sProcessMgr.Block_Current_Process();

    return true;
}

bool CPipe::Try_Wait_All_Reserve(uint32_t count) {
    spinlock_lock(&mBuffer_Lock);

    if (mSem_Busy->Get_Current_Count() >= count) {
        spinlock_unlock(&mBuffer_Lock);
        return true;
    }

    spinlock_unlock(&mBuffer_Lock);
    return false;
}

uint32_t CPipe::Notify(uint32_t count) {
    return IFile::Notify(count);
}
