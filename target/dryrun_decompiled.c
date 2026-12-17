/* Ghidra Headless Decompiler Export (Stripped Binary: dryrun_gateway.bin) */
/* Architecture: x86_64 | Base: 0x00400000 | Note: Symbols stripped        */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Auxiliary telemetry table padding (unrelated functions omitted / stubbed) */
static uint32_t DAT_00404000 = 0x00000000;
static uint32_t DAT_00404004 = 0x00000000;

void FUN_00401000(void) {
    DAT_00404000 = 1;
    DAT_00404004 = 0;
}

uint32_t FUN_00401020(uint32_t param_1) {
    DAT_00404004 += param_1;
    return DAT_00404004;
}

/* Suspected frame integrity routine */
uint16_t FUN_00401040(const uint8_t *param_1, size_t param_2) {
    uint16_t uVar1 = 0x5a5a;
    size_t iVar2 = 0;

    while (iVar2 < param_2) {
        uVar1 = (uint16_t)(((uVar1 << 3) | (uVar1 >> 13)) & 0xffff);
        uVar1 = (uint16_t)(uVar1 ^ param_1[iVar2]);
        uVar1 = (uint16_t)((uVar1 + 0x1337) & 0xffff);
        iVar2 = iVar2 + 1;
    }
    return uVar1;
}

/* Helper command filter */
int FUN_00401090(uint8_t param_1) {
    if ((param_1 == 0x10) || (param_1 == 0x20) || (param_1 == 0x30)) {
        return 1;
    }
    return 0;
}

/* Diagnostics stub */
void FUN_004010c0(uint8_t tag, uint8_t len, const uint8_t *buf) {
    if (len > 0 && buf[0] != 0) {
        FUN_00401020((uint32_t)tag + (uint32_t)len);
    }
}

/* Core ingress packet dispatcher */
int FUN_00401120(const uint8_t *param_1, size_t param_2) {
    uint16_t uVar_len;
    uint16_t uVar_expected_chk;
    uint16_t uVar_actual_chk;
    size_t sVar_end;
    size_t sVar_off;
    uint8_t bVar_tag;
    uint8_t bVar_tlen;
    uint8_t local_58[64];

    /* Minimum frame size check */
    if (param_2 < 8) {
        return -1;
    }

    /* Header magic & version check */
    if ((param_1[0] != 0x51) || (param_1[1] != 0x57)) {
        return -2;
    }
    if (param_1[2] != 0x01) {
        return -3;
    }
    if (FUN_00401090(param_1[3]) == 0) {
        return -4;
    }

    /* Little-endian 16-bit field at offset 4 */
    uVar_len = (uint16_t)param_1[4] | ((uint16_t)param_1[5] << 8);
    if ((size_t)uVar_len + 8 != param_2) {
        return -5;
    }

    /* Tail 2-byte verification */
    uVar_expected_chk = FUN_00401040(param_1, param_2 - 2);
    uVar_actual_chk = (uint16_t)param_1[param_2 - 2] | ((uint16_t)param_1[param_2 - 1] << 8);
    if (uVar_expected_chk != uVar_actual_chk) {
        return -6;
    }

    /* Payload item loop */
    sVar_off = 6;
    sVar_end = 6 + (size_t)uVar_len;
    while (sVar_off < sVar_end) {
        if (sVar_off + 2 > sVar_end) {
            return -7;
        }
        bVar_tag = param_1[sVar_off];
        bVar_tlen = param_1[sVar_off + 1];

        /* BUG: Missing checks for (sVar_off + 2 + bVar_tlen <= sVar_end) and (bVar_tlen <= 64) */
        memset(local_58, 0, sizeof(local_58));
        memcpy(local_58, param_1 + sVar_off + 2, (size_t)bVar_tlen);
        FUN_004010c0(bVar_tag, bVar_tlen, local_58);

        sVar_off = sVar_off + 2 + (size_t)bVar_tlen;
    }

    return 0;
}
