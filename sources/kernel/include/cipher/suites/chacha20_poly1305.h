#pragma once

#include <cipher/aead_cipher_base.h>

class CChaCha20_Poly1305 final : public CAead_Cipher_Base {
    private:
        virtual bool Seal(const TCipher_Input& input, uint8_t* out, uint8_t* tag) const override;

        virtual bool Open_Unverified(const TCipher_Input& input, uint8_t* out, uint8_t* expected_tag) const override;

    public:
        CChaCha20_Poly1305();
};
