/*
 * Live-migration aarch64 cpuinfo: writes cpuinfo.img and validates it
 * against the host for --cpu-cap and "criu cpuinfo check".
 *
 * The Makefile builds this file instead of the upstream stubs in cpu.c.
 */

#undef LOG_PREFIX
#define LOG_PREFIX "cpu: "

#include <compel/cpu.h>

#include "cr_options.h"
#include "image.h"
#include "log.h"
#include "util.h"
#include "cpu.h"

#include "protobuf.h"
#include "images/cpuinfo.pb-c.h"

static compel_cpuinfo_t rt_cpu_info;

/*
 * Bits of each hwcap word that the instruction check ignores:
 * they describe the kernel, not instructions a process can use.
 */
static const uint64_t ins_ignored_hwcap_mask[AARCH64_HWCAP_WORDS] = {
	[0] = AARCH64_FEATURE_BIT(AARCH64_FEATURE_EVTSTRM) | AARCH64_FEATURE_BIT(AARCH64_FEATURE_CPUID),
};

/* Features that carry register state the process may use */
static const struct {
	unsigned int feature;
	const char *name;
} fpu_features[] = {
	{ AARCH64_FEATURE_FP, "fp" },
	{ AARCH64_FEATURE_ASIMD, "asimd" },
	{ AARCH64_FEATURE_SVE, "sve" },
	{ AARCH64_FEATURE_SME, "sme" },
};

int cpu_init(void)
{
	compel_cpu_copy_cpuinfo(&rt_cpu_info);
	return 0;
}

int cpu_dump_cpuinfo(void)
{
	CpuinfoAarch64Entry entries[AARCH64_MAX_CPU_IDS];
	CpuinfoAarch64Entry *entry_ptrs[AARCH64_MAX_CPU_IDS];
	CpuinfoEntry cpu_info = CPUINFO_ENTRY__INIT;
	uint32_t i, nr_entries;
	struct cr_img *img;
	int ret;

	/* If no CPU identity (MIDR_EL1) is known, write one entry without the identity fields */
	nr_entries = rt_cpu_info.nr_ids ? rt_cpu_info.nr_ids : 1;

	for (i = 0; i < nr_entries; i++) {
		CpuinfoAarch64Entry *e = &entries[i];

		cpuinfo_aarch64_entry__init(e);

		if (rt_cpu_info.nr_ids) {
			e->has_implementer = e->has_part = e->has_variant = e->has_revision = true;
			e->implementer = rt_cpu_info.ids[i].implementer;
			e->part = rt_cpu_info.ids[i].part;
			e->variant = rt_cpu_info.ids[i].variant;
			e->revision = rt_cpu_info.ids[i].revision;
		}

		e->n_hwcap = AARCH64_HWCAP_WORDS;
		e->hwcap = (uint64_t *)rt_cpu_info.hwcap;

		if (rt_cpu_info.sve_vl_max) {
			e->has_sve_vl_max = true;
			e->sve_vl_max = rt_cpu_info.sve_vl_max;
		}
		if (rt_cpu_info.sme_vl_max) {
			e->has_sme_vl_max = true;
			e->sme_vl_max = rt_cpu_info.sme_vl_max;
		}

		entry_ptrs[i] = e;
	}

	cpu_info.n_aarch64_entry = nr_entries;
	cpu_info.aarch64_entry = entry_ptrs;

	img = open_image(CR_FD_CPUINFO, O_DUMP);
	if (!img)
		return -1;

	ret = pb_write_one(img, &cpu_info, PB_CPUINFO);
	close_image(img);
	return ret;
}

static uint64_t img_hwcap(CpuinfoAarch64Entry *e, size_t i)
{
	return i < e->n_hwcap ? e->hwcap[i] : 0;
}

static uint64_t rt_hwcap(size_t i)
{
	return i < AARCH64_HWCAP_WORDS ? rt_cpu_info.hwcap[i] : 0;
}

static size_t nr_hwcap_words_to_compare(CpuinfoAarch64Entry *e)
{
	return e->n_hwcap > AARCH64_HWCAP_WORDS ? e->n_hwcap : AARCH64_HWCAP_WORDS;
}

/*
 * A process may have the vector length built into its code or cached in
 * memory, so the host must have the vector length of the image. An image
 * with SVE / SME but without a vector length comes from a failed probe.
 * Its vector length is unknown, so refuse it.
 */
static int validate_vl(CpuinfoAarch64Entry *e, unsigned int feature, const char *name, bool has_img_vl,
		       uint32_t img_vl, uint32_t rt_vl)
{
	if (!(img_hwcap(e, AARCH64_FEATURE_WORD(feature)) & AARCH64_FEATURE_BIT(feature)))
		return 0;

	if (!has_img_vl) {
		pr_err("%s vector length of image is unknown\n", name);
		return -1;
	}
	if (img_vl != rt_vl) {
		pr_err("%s vector length mismatch (image %u, host %u)\n", name, img_vl, rt_vl);
		return -1;
	}

	return 0;
}

static int validate_fpu(CpuinfoAarch64Entry *e)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(fpu_features); i++) {
		unsigned int f = fpu_features[i].feature;
		uint64_t bit = AARCH64_FEATURE_BIT(f);

		if ((img_hwcap(e, AARCH64_FEATURE_WORD(f)) & bit) && !(rt_hwcap(AARCH64_FEATURE_WORD(f)) & bit)) {
			pr_err("FPU feature %s required by image is not supported on host\n", fpu_features[i].name);
			return -1;
		}
	}

	if (validate_vl(e, AARCH64_FEATURE_SVE, "SVE", e->has_sve_vl_max, e->sve_vl_max, rt_cpu_info.sve_vl_max))
		return -1;
	if (validate_vl(e, AARCH64_FEATURE_SME, "SME", e->has_sme_vl_max, e->sme_vl_max, rt_cpu_info.sme_vl_max))
		return -1;

	return 0;
}

static int validate_ins(CpuinfoAarch64Entry *e)
{
	size_t i, n = nr_hwcap_words_to_compare(e);
	int ret = 0;

	for (i = 0; i < n; i++) {
		uint64_t ignored = i < AARCH64_HWCAP_WORDS ? ins_ignored_hwcap_mask[i] : 0;
		uint64_t missing = img_hwcap(e, i) & ~rt_hwcap(i) & ~ignored;

		if (missing) {
			pr_err("CPU features of hwcap word %zu required by image are not supported on host (%#llx)\n",
			       i, (unsigned long long)missing);
			ret = -1;
		}
	}

	return ret;
}

static bool rt_has_cpu_id(CpuinfoAarch64Entry *e)
{
	uint32_t i;

	for (i = 0; i < rt_cpu_info.nr_ids; i++) {
		compel_cpu_id_t *id = &rt_cpu_info.ids[i];

		if (id->implementer == e->implementer && id->part == e->part && id->variant == e->variant &&
		    id->revision == e->revision)
			return true;
	}
	return false;
}

static int validate_strict_hwcap(CpuinfoAarch64Entry *e)
{
	size_t i, n = nr_hwcap_words_to_compare(e);

	for (i = 0; i < n; i++) {
		if (img_hwcap(e, i) != rt_hwcap(i)) {
			pr_err("CPU features of hwcap word %zu do not match host (image %#llx, host %#llx)\n", i,
			       (unsigned long long)img_hwcap(e, i), (unsigned long long)rt_hwcap(i));
			return -1;
		}
	}

	return 0;
}

static int validate_strict(CpuinfoEntry *img_cpu_info)
{
	CpuinfoAarch64Entry *e;
	uint32_t i, nr_img_ids = 0;

	for (i = 0; i < img_cpu_info->n_aarch64_entry; i++) {
		e = img_cpu_info->aarch64_entry[i];
		if (validate_strict_hwcap(e))
			return -1;
		if (!e->has_implementer)
			continue;
		nr_img_ids++;
		if (!rt_has_cpu_id(e)) {
			pr_err("CPU %#x:%#x r%up%u of image is not present on host\n", e->implementer, e->part,
			       e->variant, e->revision);
			return -1;
		}
	}

	if (nr_img_ids != rt_cpu_info.nr_ids) {
		pr_err("CPU identities do not match host (image %u, host %u)\n", nr_img_ids, rt_cpu_info.nr_ids);
		return -1;
	}

	return 0;
}

static int validate_features(CpuinfoEntry *img_cpu_info)
{
	size_t i;

	for (i = 0; i < img_cpu_info->n_aarch64_entry; i++) {
		CpuinfoAarch64Entry *e = img_cpu_info->aarch64_entry[i];

		if ((opts.cpu_cap & CPU_CAP_FPU) && validate_fpu(e))
			return -1;

		if ((opts.cpu_cap & CPU_CAP_INS) && validate_ins(e))
			return -1;
	}

	if ((opts.cpu_cap & CPU_CAP_CPU) && validate_strict(img_cpu_info))
		return -1;

	return 0;
}

int cpu_validate_cpuinfo(void)
{
	CpuinfoEntry *img_cpu_info = NULL;
	struct cr_img *img;
	int ret = -1;

	img = open_image(CR_FD_CPUINFO, O_RSTR);
	if (!img)
		return -1;

	if (empty_image(img)) {
		pr_err("No cpuinfo image\n");
		close_image(img);
		return -1;
	}

	if (pb_read_one(img, &img_cpu_info, PB_CPUINFO) < 0)
		goto err;

	if (img_cpu_info->n_aarch64_entry == 0) {
		pr_err("No aarch64 related cpuinfo in image\n");
		goto err;
	}

	ret = validate_features(img_cpu_info);
err:
	if (img_cpu_info)
		cpuinfo_entry__free_unpacked(img_cpu_info, NULL);
	close_image(img);
	return ret;
}

int cpuinfo_dump(void)
{
	if (cpu_init())
		return -1;
	if (cpu_dump_cpuinfo())
		return -1;
	return 0;
}

int cpuinfo_check(void)
{
	if (cpu_init())
		return 1;

	/* With --cpu-cap=none this command would check nothing, so check all, as x86 does */
	if (opts.cpu_cap == CPU_CAP_NONE)
		opts.cpu_cap = CPU_CAP_ALL;

	if (cpu_validate_cpuinfo())
		return 1;

	return 0;
}
