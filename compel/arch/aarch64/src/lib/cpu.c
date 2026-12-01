#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>

#include "compel-cpu.h"

#include "common/bitops.h"

#include "log.h"

#undef LOG_PREFIX
#define LOG_PREFIX "cpu: "

/* Fallbacks for older headers: include/uapi/linux/auxvec.h */
#ifndef AT_HWCAP2
#define AT_HWCAP2 26
#endif
#ifndef AT_HWCAP3
#define AT_HWCAP3 29
#endif
#ifndef AT_HWCAP4
#define AT_HWCAP4 30
#endif

/* Fallbacks for older headers: include/uapi/linux/prctl.h */
#ifndef PR_SVE_SET_VL
#define PR_SVE_SET_VL	   50
#define PR_SVE_GET_VL	   51
#define PR_SVE_VL_LEN_MASK 0xffff
#define PR_SVE_VL_INHERIT  (1 << 17)
#endif
#ifndef PR_SME_SET_VL
#define PR_SME_SET_VL	   63
#define PR_SME_GET_VL	   64
#define PR_SME_VL_LEN_MASK 0xffff
#define PR_SME_VL_INHERIT  (1 << 17)
#endif

/*
 * The kernel's __SVE_VL_MAX in bytes (arch/arm64/include/uapi/asm/sve_context.h).
 * It is above any vector length a CPU implements, so the kernel clamps it.
 */
#define AARCH64_VL_REQUEST_MAX 8192

#define CPU_SYSFS_DIR "/sys/devices/system/cpu"

static compel_cpuinfo_t rt_info;

static void fetch_rt_cpuinfo(void)
{
	static bool rt_info_done = false;

	if (!rt_info_done) {
		compel_cpuid(&rt_info);
		rt_info_done = true;
	}
}

void compel_set_cpu_cap(compel_cpuinfo_t *info, unsigned int feature)
{
	if (AARCH64_FEATURE_WORD(feature) < AARCH64_HWCAP_WORDS)
		info->hwcap[AARCH64_FEATURE_WORD(feature)] |= AARCH64_FEATURE_BIT(feature);
}

void compel_clear_cpu_cap(compel_cpuinfo_t *info, unsigned int feature)
{
	if (AARCH64_FEATURE_WORD(feature) < AARCH64_HWCAP_WORDS)
		info->hwcap[AARCH64_FEATURE_WORD(feature)] &= ~AARCH64_FEATURE_BIT(feature);
}

int compel_test_cpu_cap(compel_cpuinfo_t *info, unsigned int feature)
{
	if (AARCH64_FEATURE_WORD(feature) >= AARCH64_HWCAP_WORDS)
		return 0;
	return !!(info->hwcap[AARCH64_FEATURE_WORD(feature)] & AARCH64_FEATURE_BIT(feature));
}

int compel_test_fpu_cap(compel_cpuinfo_t *info, unsigned int feature)
{
	return 0;
}

/* MIDR_EL1 fields, as in arch/arm64/include/asm/cputype.h */
static compel_cpu_id_t midr_to_id(uint64_t midr)
{
	compel_cpu_id_t id = {
		.implementer = (midr >> 24) & 0xff,
		.variant = (midr >> 20) & 0xf,
		.part = (midr >> 4) & 0xfff,
		.revision = midr & 0xf,
	};

	return id;
}

static void add_cpu_id(compel_cpuinfo_t *info, compel_cpu_id_t id)
{
	uint32_t i;

	for (i = 0; i < info->nr_ids; i++) {
		if (!memcmp(&info->ids[i], &id, sizeof(id)))
			return;
	}

	if (info->nr_ids == AARCH64_MAX_CPU_IDS) {
		pr_warn("More than %d distinct CPU identities, ignoring the rest\n", AARCH64_MAX_CPU_IDS);
		return;
	}
	info->ids[info->nr_ids++] = id;
}

/*
 * Prefer sysfs: it lists every CPU, MRS sees only the CPU it runs on.
 * The files are readable without privileges.
 */
static void read_cpu_ids_sysfs(compel_cpuinfo_t *info)
{
	struct dirent *de;
	DIR *dir;

	dir = opendir(CPU_SYSFS_DIR);
	if (!dir)
		return;

	while ((de = readdir(dir))) {
		char path[PATH_MAX];
		unsigned long long midr;
		unsigned int cpu;
		int ret;
		FILE *f;

		if (sscanf(de->d_name, "cpu%u", &cpu) != 1)
			continue;

		snprintf(path, sizeof(path), CPU_SYSFS_DIR "/cpu%u/regs/identification/midr_el1", cpu);
		f = fopen(path, "r");
		if (!f)
			continue;
		ret = fscanf(f, "%llx", &midr);
		fclose(f);
		if (ret == 1)
			add_cpu_id(info, midr_to_id(midr));
	}

	closedir(dir);
}

/*
 * MRS of MIDR_EL1 traps to the kernel, which emulates it when
 * HWCAP_CPUID is set. It gives the identity of the current CPU only.
 */
static void read_cpu_id_mrs(compel_cpuinfo_t *info)
{
	uint64_t midr;

	if (!compel_test_cpu_cap(info, AARCH64_FEATURE_CPUID))
		return;

	asm volatile("mrs %0, midr_el1" : "=r"(midr));
	add_cpu_id(info, midr_to_id(midr));
}

/*
 * Setting the vector length discards the SVE / ZA register state of
 * this thread. Call this function only while the thread has no SVE / ZA
 * state to keep.
 *
 * Return 0 if the maximum is unknown.
 */
static uint32_t probe_vl_max(int set_vl, int get_vl, unsigned long len_mask, unsigned long inherit)
{
	int old, max;

	old = prctl(get_vl, 0, 0, 0, 0);
	if (old < 0)
		return 0;

	max = prctl(set_vl, AARCH64_VL_REQUEST_MAX, 0, 0, 0);
	if (max < 0) {
		pr_warn("Can't probe the maximum vector length: %s\n", strerror(errno));
		return 0;
	}

	if (prctl(set_vl, old & (len_mask | inherit), 0, 0, 0) < 0)
		pr_warn("Can't restore the vector length: %s\n", strerror(errno));

	return max & len_mask;
}

int compel_cpuid(compel_cpuinfo_t *info)
{
	static const unsigned long hwcap_types[AARCH64_HWCAP_WORDS] = {
		AT_HWCAP,
		AT_HWCAP2,
		AT_HWCAP3,
		AT_HWCAP4,
	};
	uint32_t i;

	memset(info, 0, sizeof(*info));

	for (i = 0; i < AARCH64_HWCAP_WORDS; i++)
		info->hwcap[i] = getauxval(hwcap_types[i]);

	read_cpu_ids_sysfs(info);
	if (!info->nr_ids)
		read_cpu_id_mrs(info);

	if (compel_test_cpu_cap(info, AARCH64_FEATURE_SVE))
		info->sve_vl_max = probe_vl_max(PR_SVE_SET_VL, PR_SVE_GET_VL, PR_SVE_VL_LEN_MASK, PR_SVE_VL_INHERIT);
	if (compel_test_cpu_cap(info, AARCH64_FEATURE_SME))
		info->sme_vl_max = probe_vl_max(PR_SME_SET_VL, PR_SME_GET_VL, PR_SME_VL_LEN_MASK, PR_SME_VL_INHERIT);

	pr_debug("hwcap %#llx %#llx %#llx %#llx, %u cpu id(s), sve_vl_max %u, sme_vl_max %u\n",
		 (unsigned long long)info->hwcap[0], (unsigned long long)info->hwcap[1],
		 (unsigned long long)info->hwcap[2], (unsigned long long)info->hwcap[3], info->nr_ids,
		 info->sve_vl_max, info->sme_vl_max);

	return 0;
}

bool compel_cpu_has_feature(unsigned int feature)
{
	fetch_rt_cpuinfo();
	return compel_test_cpu_cap(&rt_info, feature);
}

bool compel_fpu_has_feature(unsigned int feature)
{
	fetch_rt_cpuinfo();
	return compel_test_fpu_cap(&rt_info, feature);
}

uint32_t compel_fpu_feature_size(unsigned int feature)
{
	fetch_rt_cpuinfo();
	return 0;
}

uint32_t compel_fpu_feature_offset(unsigned int feature)
{
	fetch_rt_cpuinfo();
	return 0;
}

void compel_cpu_clear_feature(unsigned int feature)
{
	fetch_rt_cpuinfo();
	return compel_clear_cpu_cap(&rt_info, feature);
}

void compel_cpu_copy_cpuinfo(compel_cpuinfo_t *c)
{
	fetch_rt_cpuinfo();
	memcpy(c, &rt_info, sizeof(rt_info));
}
