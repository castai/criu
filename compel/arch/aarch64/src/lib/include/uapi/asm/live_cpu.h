#ifndef UAPI_COMPEL_ASM_LIVE_CPU_H__
#define UAPI_COMPEL_ASM_LIVE_CPU_H__

#include <stdint.h>

/*
 * Hardware capability words from the auxiliary vector:
 * [0] = AT_HWCAP, [1] = AT_HWCAP2, [2] = AT_HWCAP3, [3] = AT_HWCAP4.
 * A word the kernel does not provide is zero.
 */
#define AARCH64_HWCAP_WORDS 4

/* Maximum number of distinct CPU identities (MIDR_EL1) kept per host */
#define AARCH64_MAX_CPU_IDS 16

/*
 * A feature is a bit in the hwcap words, at index word * 64 + bit.
 * The bit values are the HWCAP_* / HWCAP2_* values from <asm/hwcap.h>.
 */
#define AARCH64_FEATURE(word, bit)    ((word) * 64 + (bit))
#define AARCH64_FEATURE_WORD(feature) ((feature) / 64)
#define AARCH64_FEATURE_BIT(feature)  (1ULL << ((feature) % 64))

#define AARCH64_FEATURE_FP	AARCH64_FEATURE(0, 0)
#define AARCH64_FEATURE_ASIMD	AARCH64_FEATURE(0, 1)
#define AARCH64_FEATURE_EVTSTRM AARCH64_FEATURE(0, 2)
#define AARCH64_FEATURE_CPUID	AARCH64_FEATURE(0, 11)
#define AARCH64_FEATURE_SVE	AARCH64_FEATURE(0, 22)
#define AARCH64_FEATURE_SME	AARCH64_FEATURE(1, 23)

/* Fields of MIDR_EL1 */
typedef struct {
	uint32_t implementer;
	uint32_t part;
	uint32_t variant;
	uint32_t revision;
} compel_cpu_id_t;

typedef struct {
	uint64_t hwcap[AARCH64_HWCAP_WORDS];

	uint32_t nr_ids;
	compel_cpu_id_t ids[AARCH64_MAX_CPU_IDS];

	/* Maximum vector lengths in bytes. 0 without SVE / SME or if the probe fails. */
	uint32_t sve_vl_max;
	uint32_t sme_vl_max;
} compel_cpuinfo_t;

#endif /* UAPI_COMPEL_ASM_LIVE_CPU_H__ */
