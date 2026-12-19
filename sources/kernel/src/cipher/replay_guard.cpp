#include <cipher/replay_guard.h>

namespace {
    // validace prefixu
    bool Prefix_Equal(const uint8_t* prefix_a, const uint8_t* prefix_b) {
        for (uint32_t i = 0; i < Replay_Guard_Prefix_Len; i++) {
            if (prefix_a[i] != prefix_b[i]) {
                return false;
            }
        }

        return true;
    }
}

void Replay_Guard_Init(TReplay_Guard& guard) {
    for (TReplay_Guard_Entry& entry : guard.entries) {
        for (uint32_t i = 0; i < Replay_Guard_Prefix_Len; i++) {
            entry.prefix[i] = 0;
        }

        entry.last_counter = 0;
        entry.used = false;
    }
}

bool Replay_Guard_Accept(TReplay_Guard& guard, const uint8_t* prefix, uint32_t counter) {
    for (TReplay_Guard_Entry& entry : guard.entries) {
        // polozky se obsazuji postupne a neuvolnuji, takze za prvni volnou uz znamy prefix byt nemuze
        if (!entry.used) {
            for (uint32_t i = 0; i < Replay_Guard_Prefix_Len; i++) {
                entry.prefix[i] = prefix[i];
            }

            entry.last_counter = counter;
            entry.used = true;
            return true;
        }

        if (Prefix_Equal(entry.prefix, prefix)) {
            if (counter <= entry.last_counter) {
                return false;
            }

            entry.last_counter = counter;
            return true;
        }
    }

    // novy prefix, ale tabulka je plna - REPLAY
    return false;
}
