// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Julius Bairaktaris <julius@bairaktaris.de> */

#include <linux/clk.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/pm.h>
#include <linux/reset.h>
#include <linux/seq_file.h>

#include <kunit/static_stub.h>
#include <kunit/visibility.h>

#include "ppe_flow.h"
#include "ppe_mroute.h"
#include "ppe_port.h"
#include "ppe_shape.h"
#include "ppe_tc.h"

/**
 * ppe_core_init() - set up locks, tables and allocators
 * @ppe: the packet engine, with @soc and @dev filled in
 *
 * Return: 0 or -ENOMEM.
 */
int ppe_core_init(struct ppe *ppe)
{
	int ret;

	mutex_init(&ppe->conf);

	ret = ppe_tbl_init(ppe);
	if (ret)
		return ret;

	ret = ppe_res_init(ppe);
	if (ret)
		ppe_tbl_exit(ppe);

	return ret;
}

void ppe_core_exit(struct ppe *ppe)
{
	ppe_res_exit(ppe);
	ppe_tbl_exit(ppe);
	mutex_destroy(&ppe->conf);
}

static void ppe_clk_off(void *clk)
{
	clk_disable_unprepare(clk);
}

/**
 * ppe_child_clk() - find and run a clock of a node below the device's
 * @ppe: the packet engine
 * @np: the node
 * @name: name of the clock there
 *
 * It runs until the device is unbound.
 *
 * Return: the clock or an error pointer.
 */
struct clk *ppe_child_clk(struct ppe *ppe, struct device_node *np,
			  const char *name)
{
	struct clk *clk;
	int ret;

	clk = devm_get_clk_from_child(ppe->dev, np, name);
	if (IS_ERR(clk)) {
		dev_err_probe(ppe->dev, PTR_ERR(clk), "%pOF: no clock %s\n", np,
			      name);
		return clk;
	}

	ret = clk_prepare_enable(clk);
	if (!ret)
		ret = devm_add_action_or_reset(ppe->dev, ppe_clk_off, clk);

	return ret ? ERR_PTR(ret) : clk;
}

/* The reset takes the switch and its tables, not the DMA engine or the PHYs. */
static int ppe_hw_init(struct ppe *ppe)
{
	struct device *dev = ppe->dev;
	struct clk_bulk_data *clks;
	struct reset_control *rst;
	struct clk *clk;
	int ret;

	ret = devm_clk_bulk_get_all_enabled(dev, &clks);
	if (ret < 0)
		return dev_err_probe(dev, ret, "no clocks\n");

	clk = devm_clk_get(dev, "ppe");
	if (IS_ERR(clk))
		return dev_err_probe(dev, PTR_ERR(clk), "no clock ppe\n");
	ppe->clk_rate = clk_get_rate(clk);

	rst = devm_reset_control_get_exclusive(dev, NULL);
	if (IS_ERR(rst))
		return dev_err_probe(dev, PTR_ERR(rst), "no reset\n");

	reset_control_assert(rst);
	msleep(100);
	reset_control_deassert(rst);
	msleep(100);

	return 0;
}

/* A KUnit test has registers in memory from here on. */
VISIBLE_IF_KUNIT int ppe_state_init(struct ppe *ppe)
{
	KUNIT_STATIC_STUB_REDIRECT(ppe_state_init, ppe);

	ppe_tbl_load(ppe);

	return 0;
}
EXPORT_SYMBOL_IF_KUNIT(ppe_state_init);

static int ppe_counters_init(struct ppe *ppe)
{
	ppe_mib_start(ppe);

	return 0;
}

static int ppe_verify_show(struct seq_file *s, void *unused)
{
	ppe_tbl_verify(s->private, s);

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(ppe_verify);

static int ppe_flows_show(struct seq_file *s, void *unused)
{
	ppe_flow_show(s->private, s);

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(ppe_flows);

static int ppe_shaper_show(struct seq_file *s, void *unused)
{
	ppe_shape_show(s->private, s);

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(ppe_shaper);

static int ppe_resources_show(struct seq_file *s, void *unused)
{
	ppe_res_show(s->private, s);

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(ppe_resources);

static int ppe_debugfs_init(struct ppe *ppe)
{
	ppe->debugfs = debugfs_create_dir("qcom-ppe", NULL);
	debugfs_create_file("verify", 0400, ppe->debugfs, ppe,
			    &ppe_verify_fops);
	debugfs_create_file("flows", 0400, ppe->debugfs, ppe, &ppe_flows_fops);
	debugfs_create_file("shaper", 0400, ppe->debugfs, ppe,
			    &ppe_shaper_fops);
	debugfs_create_file("resources", 0400, ppe->debugfs, ppe,
			    &ppe_resources_fops);

	return 0;
}

static void ppe_debugfs_exit(struct ppe *ppe)
{
	debugfs_remove(ppe->debugfs);
}

/* What a probe does, in order. A removal goes back the same way. */
static const struct {
	int (*init)(struct ppe *ppe);
	void (*exit)(struct ppe *ppe);
} ppe_stages[] = {
	{ ppe_ports_wait },
	{ ppe_hw_init },
	{ ppe_core_init, ppe_core_exit },
	{ ppe_state_init },
	{ ppe_l2_init },
	{ ppe_shape_init },
	{ ppe_flow_init, ppe_flow_exit },
	{ ppe_mroute_init, ppe_mroute_exit },
	{ ppe_trap_init },
	{ ppe_queue_init, ppe_queue_exit },
	{ ppe_edma_init },
	{ ppe_switchdev_init, ppe_switchdev_exit },
	{ ppe_rule_init, ppe_rule_exit },
	{ ppe_tc_init, ppe_tc_exit },
	{ ppe_devlink_init, ppe_devlink_exit },
	{ ppe_ports_init, ppe_ports_exit },
	{ ppe_lane_init, ppe_lane_exit },
	{ ppe_counters_init, ppe_mib_stop },
	{ ppe_debugfs_init, ppe_debugfs_exit },
	{ ppe_devlink_start, ppe_devlink_stop },
};

static void ppe_stages_exit(struct ppe *ppe, unsigned int n)
{
	while (n--)
		if (ppe_stages[n].exit)
			ppe_stages[n].exit(ppe);
}

static int ppe_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	unsigned int i;
	struct ppe *ppe;
	int ret;

	ppe = devm_kzalloc(dev, sizeof(*ppe), GFP_KERNEL);
	if (!ppe)
		return -ENOMEM;

	ppe->dev = dev;
	ppe->soc = of_device_get_match_data(dev);
	ppe->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(ppe->base))
		return PTR_ERR(ppe->base);

	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return ret;

	for (i = 0; i < ARRAY_SIZE(ppe_stages); i++) {
		ret = ppe_stages[i].init(ppe);
		if (ret) {
			ppe_stages_exit(ppe, i);
			return ret;
		}
	}
	platform_set_drvdata(pdev, ppe);

	return 0;
}

static void ppe_remove(struct platform_device *pdev)
{
	ppe_stages_exit(platform_get_drvdata(pdev), ARRAY_SIZE(ppe_stages));
}

static void ppe_shutdown(struct platform_device *pdev)
{
	struct ppe *ppe = platform_get_drvdata(pdev);

	ppe_ports_close(ppe);
	ppe_edma_shutdown(ppe);
}

static const struct of_device_id ppe_of_match[] = {
	{ .compatible = "qcom,ipq6018-ppe", .data = &ppe_soc_ipq6018 },
	{ .compatible = "qcom,ipq8074-ppe", .data = &ppe_soc_ipq8074 },
	{}
};
MODULE_DEVICE_TABLE(of, ppe_of_match);

static struct platform_driver ppe_driver = {
	.probe		= ppe_probe,
	.remove		= ppe_remove,
	.shutdown	= ppe_shutdown,
	.driver = {
		.name		= "qcom-ppe-v1",
		.of_match_table	= ppe_of_match,
	},
};
module_platform_driver(ppe_driver);

MODULE_DESCRIPTION("Qualcomm IPQ807x and IPQ60xx Ethernet driver");
MODULE_LICENSE("GPL");
