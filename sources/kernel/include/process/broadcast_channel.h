#pragma once

#include <fs/filesystem.h>
#include "mutex.h"

constexpr uint32_t Max_Broadcast_Readers = 16;
constexpr uint32_t Broadcast_No_Message = 0;

class CBroadcast_Channel : public IFile {
    private:
        struct TReader_Info {
            uint32_t pid;
            uint32_t last_read_generation;
        };

        char *mBuffer = nullptr;
        uint32_t mSize = 0;
        uint32_t mMessage_Length = 0;
        uint32_t mGeneration = 0;

        TReader_Info mReaders[Max_Broadcast_Readers];
        uint32_t mReader_Count = 0;

        CMutex mMutex;

    public:
        CBroadcast_Channel();
        ~CBroadcast_Channel();

        void Reset(uint32_t size);

        // kapacita kanalu v bajtech (mSize); meni se jen v Reset, takze je pevna, dokud je kanal drzen
        // kapacita kanalu = nejvetsi zprava; jedno Read s dostatecnym bufferem vrati cele zpravy (viz Preserves_Message_Boundaries)
        uint32_t Get_Capacity() const override { return mSize; }

        // broadcast je zpravovy kanal: jedno Read vrati presne jeden Write, takze dekorator cte zaznamy cele
        bool Preserves_Message_Boundaries() const override { return true; }

        virtual uint32_t Read(char *buffer, uint32_t len) override;
        virtual uint32_t Write(const char *buffer, uint32_t len) override;
        virtual bool Close() override;
        virtual bool Wait(uint32_t count) override;
        virtual bool Try_Wait_All_Reserve(uint32_t count) override;
};
