/*
 * Live-migration aarch64 CPU probing: HWCAPs, MIDR_EL1 and SVE / SME
 * vector lengths for cpuinfo dump and check.
 *
 * compel/Makefile builds this file instead of cpu.c on aarch64, so the
 * upstream cpu.c (also used by arm through a symlink) stays unchanged.
 */

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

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
#define PR_SVE_VL_LEN_MASK 0xffff
#endif
#ifndef PR_SME_SET_VL
#define PR_SME_SET_VL	   63
#define PR_SME_VL_LEN_MASK 0xffff
#endif

/*
 * The kernel's __SVE_VL_MAX in bytes (arch/arm64/include/uapi/asm/sve_context.h).
 * It is above any vector length a CPU implements. The kernel clamps this
 * request to the largest vector length that the system supports.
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
 * Prefer sysfs. It lists every CPU. MRS sees only the CPU it runs on.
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
 * PR_SVE_SET_VL / PR_SME_SET_VL change the vector length of the calling
 * thread and discard its SVE / ZA register state. The processes that criu
 * forks later inherit the vector length. So probe in a child.
 * The child has no exit signal: it sends no SIGCHLD to the handlers
 * of the caller, and only waitpid() with __WALL reaps it.
 *
 * Return 0 if the maximum is unknown.
 */
static uint32_t probe_vl_max(int set_vl, unsigned long len_mask)
{
	int pfd[2], status, vl = 0;
	pid_t pid;

	if (pipe(pfd)) {
		pr_perror("Can't create a pipe to probe the vector length");
		return 0;
	}

	pid = syscall(SYS_clone, 0, 0, NULL, NULL, NULL);
	if (pid == 0) {
		int ret = prctl(set_vl, AARCH64_VL_REQUEST_MAX, 0, 0, 0);

		if (ret >= 0) {
			ret &= len_mask;
			if (write(pfd[1], &ret, sizeof(ret)) != sizeof(ret))
				_exit(1);
		}
		_exit(ret < 0);
	}
	close(pfd[1]);

	if (pid < 0) {
		pr_perror("Can't start a child to probe the vector length");
	} else {
		if (read(pfd[0], &vl, sizeof(vl)) != sizeof(vl)) {
			pr_warn("Can't probe the maximum vector length\n");
			vl = 0;
		}
		if (waitpid(pid, &status, __WALL) < 0)
			pr_perror("Can't wait for the vector length probe %d", pid);
	}
	close(pfd[0]);

	return vl;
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
		info->sve_vl_max = probe_vl_max(PR_SVE_SET_VL, PR_SVE_VL_LEN_MASK);
	if (compel_test_cpu_cap(info, AARCH64_FEATURE_SME))
		info->sme_vl_max = probe_vl_max(PR_SME_SET_VL, PR_SME_VL_LEN_MASK);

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
