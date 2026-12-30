// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Julius Bairaktaris <julius@bairaktaris.de> */

/*
 * What tc asks for. A cake at the root of a port shapes what leaves by it. One at
 * the root of ppe-in0 shapes what arrives at the port whose frames are redirected
 * there. The switch does not do all that cake can: what it has to refuse stays
 * with the qdisc.
 */

#include <linux/if_ether.h>
#include <net/flow_offload.h>
#include <net/pkt_cls.h>
#include <net/sch_generic.h>

#include "ppe_edma.h"
#include "ppe_flow.h"
#include "ppe_port.h"
#include "ppe_tc.h"

/* Rates that the switch is asked for, in bytes per second: 64 kbit/s to 10 Gbit/s */
#define PPE_TC_RATE_MIN	8000
#define PPE_TC_RATE_MAX	1250000000

/* Of a port whose frames go through the loop, where they get two tags */
#define PPE_TC_MTU	((int)(PPE_LOOP_FRAME - 2 * VLAN_HLEN - ppe_port_frame(0)))

/**
 * struct ppe_tc_told - what a cake has been told of the switch's counters
 * @bytes: sent
 * @packets: the same
 * @drops: packets
 * @waiting: bytes
 */
struct ppe_tc_told {
	u64 bytes;
	u32 packets;
	u32 drops;
	u32 waiting;
};

/**
 * struct ppe_tc_cake - a cake that the switch may take over
 * @used: there is one
 * @on: the switch has taken it over
 * @handle: its handle
 * @port: port that it is for, NULL as long as no port is redirected to ppe-in0
 * @tin_mode: CAKE_DIFFSERV_*
 * @conf: what it says
 * @qstats: its counters
 * @told: of the switch's counters, what is in there
 * @before: what the switch had counted when this one took over
 */
struct ppe_tc_cake {
	bool used;
	bool on;
	u32 handle;
	struct ppe_port *port;
	u8 tin_mode;
	struct ppe_shape_conf conf;
	struct gnet_stats_queue *qstats;
	struct ppe_tc_told told;
	struct ppe_shape_sum before;
};

/**
 * struct ppe_tc_rule - a rule that the kernel carries out
 * @list: entry in &ppe_tc.rules
 * @type: kind of classifier
 * @cookie: what it is known by there
 * @dev: the port or the bond that has it
 * @out: it is for frames that leave
 */
struct ppe_tc_rule {
	struct list_head list;
	enum tc_setup_type type;
	unsigned long cookie;
	const struct net_device *dev;
	bool out;
};

/**
 * struct ppe_tc_bond - a block of rules that a bond has
 * @ppe: the packet engine
 * @dev: the bond
 * @out: it is for frames that leave
 */
struct ppe_tc_bond {
	struct ppe *ppe;
	const struct net_device *dev;
	bool out;
};

/**
 * struct ppe_tc - what tc has asked for, under the RTNL
 * @in: ppe-in0
 * @cakes: by direction
 * @redirect: cookie of the rule that redirects a port to ppe-in0
 * @root: handles of the qdiscs that somebody has put at the root of the ports
 * @off: ports that are to have nothing from tc in the switch
 * @blocks: bound to the ports and to bonds
 * @rules: those that the switch has refused
 */
struct ppe_tc {
	struct net_device *in;
	struct ppe_tc_cake cakes[PPE_SHAPE_DIRS];
	unsigned long redirect;
	u32 root[PPE_PORTS];
	u8 off;
	struct list_head blocks;
	struct list_head rules;
};

/**
 * ppe_tc_flows() - find the ports whose flows have to stay in software
 * @ppe: the packet engine
 *
 * A qdisc that the switch does not do itself has to see the packets, and so has a
 * rule. That holds for any qdisc but those that a port has by default, which have no
 * handle.
 */
void ppe_tc_flows(struct ppe *ppe)
{
	const struct ppe_tc *tc = ppe->tc;
	const struct ppe_tc_cake *up = &tc->cakes[PPE_SHAPE_UP];
	const struct ppe_tc_cake *down = &tc->cakes[PPE_SHAPE_DOWN];
	u8 in = tc->off, out = tc->off;
	const struct ppe_tc_rule *r;
	struct ppe_port *port;

	if (tc->redirect && !down->on)
		in |= BIT(down->port->id);
	for_each_ppe_port(ppe, port) {
		u32 root = tc->root[port->id];
		bool done;

		/* A cake that is about to go has the port's rate until then. */
		if (up->on && up->port == port)
			done = up->handle == root;
		else
			done = ppe_qdisc_apply(port, root);
		if (root && !done)
			out |= BIT(port->id);
	}
	list_for_each_entry(r, &tc->rules, list) {
		if (r->out)
			out |= ppe_l2_ports_of(ppe, r->dev);
		else
			in |= ppe_l2_ports_of(ppe, r->dev);
	}

	/*
	 * The classifier has both the rules and the shaper's marks for a frame at once,
	 * and a mark wins: with the DSCP and the priority that the frame came with.
	 */
	if (up->on)
		in |= ppe_rule_classes(ppe) & ~BIT(up->port->id);

	ppe_flow_keep(ppe, in, out);
}

/* cake */

static int ppe_cake_conf(const struct tc_cake_qopt_offload_params *p,
			 struct ppe_shape_conf *conf,
			 struct netlink_ext_ack *extack)
{
	/* Two packets of 1500 bytes have to fit into the delay. */
	const u64 two = 2ULL * 1538 * USEC_PER_SEC;

	if (!p->rate || p->autorate) {
		NL_SET_ERR_MSG(extack, "the switch needs a fixed bandwidth");
		return -EOPNOTSUPP;
	}
	if (p->rate < PPE_TC_RATE_MIN || p->rate > PPE_TC_RATE_MAX) {
		NL_SET_ERR_MSG(extack, "the switch shapes to 64 kbit/s up to 10 Gbit/s");
		return -EOPNOTSUPP;
	}
	if (p->atm_mode != CAKE_ATM_NONE) {
		NL_SET_ERR_MSG(extack, "the switch does not count ATM cells");
		return -EOPNOTSUPP;
	}
	if (p->flow_mode != CAKE_FLOW_DUAL_SRC &&
	    p->flow_mode != CAKE_FLOW_DUAL_DST &&
	    p->flow_mode != CAKE_FLOW_TRIPLE) {
		NL_SET_ERR_MSG(extack, "the switch shares by host and flow");
		return -EOPNOTSUPP;
	}
	/* The shortest frame has 46 bytes behind its header, also in here. */
	if (p->mpu > p->overhead + ETH_ZLEN - ETH_HLEN) {
		NL_SET_ERR_MSG(extack, "the switch has no larger mpu than the shortest frame");
		return -EOPNOTSUPP;
	}
	if (p->ack_filter != CAKE_ACK_NONE || p->wash || p->fwmark) {
		NL_SET_ERR_MSG(extack, "the switch has no ack-filter, wash or fwmark");
		return -EOPNOTSUPP;
	}

	*conf = (struct ppe_shape_conf) {
		.rate = p->rate * BITS_PER_BYTE,
		.overhead = p->overhead,
		.target = max_t(u64, p->target, div64_u64(two, p->rate)),
		.interval = max(p->interval, 1000),
	};

	switch (p->tin_mode) {
	case CAKE_DIFFSERV_BESTEFFORT:
		conf->classes = 1;
		return 0;
	case CAKE_DIFFSERV_DIFFSERV3:
	case CAKE_DIFFSERV_DIFFSERV4:
		conf->classes = PPE_SHAPE_CLASSES;
		return 0;
	default:
		NL_SET_ERR_MSG(extack, "the switch has diffserv3, diffserv4 and besteffort");
		return -EOPNOTSUPP;
	}
}

static void ppe_cake_count(struct ppe *ppe, enum ppe_shape_dir dir,
			   struct ppe_tc_told *t)
{
	struct ppe_shape_stats st;
	unsigned int i;

	ppe_shape_get_stats(ppe, dir, &st);
	*t = (struct ppe_tc_told) {
		.drops = st.sum.full,
		.waiting = st.waiting,
	};
	for (i = 0; i <= PPE_SHAPE_CLASSES; i++) {
		t->bytes += st.sum.bytes[i];
		t->packets += st.sum.packets[i];
		t->drops += st.sum.drops[i];
	}
}

static void ppe_cake_stop(struct ppe *ppe, enum ppe_shape_dir dir)
{
	struct ppe_tc_cake *c = &ppe->tc->cakes[dir];

	if (!c->on)
		return;
	c->on = false;
	ppe_shape_clear(ppe, dir);
	c->qstats->backlog -= c->told.waiting;
	c->told.waiting = 0;
}

static int ppe_cake_start(struct ppe *ppe, enum ppe_shape_dir dir,
			  struct netlink_ext_ack *extack)
{
	struct ppe_tc_cake *c = &ppe->tc->cakes[dir];
	int ret;

	if (!c->used || !c->port)
		return 0;

	if (dir == PPE_SHAPE_DOWN && c->port->dev->mtu > PPE_TC_MTU) {
		NL_SET_ERR_MSG(extack, "the port's MTU is too large for that");
		ppe_cake_stop(ppe, dir);
		return -EOPNOTSUPP;
	}

	if (dir == PPE_SHAPE_UP)
		ppe_qdisc_stop(c->port);
	c->conf.port = c->port->id;
	ret = ppe_shape_set(ppe, dir, &c->conf, extack);
	if (ret) {
		ppe_cake_stop(ppe, dir);
		return ret;
	}
	if (!c->on) {
		memset(&c->told, 0, sizeof(c->told));
		memset(&c->before, 0, sizeof(c->before));
	}
	c->on = true;

	return 0;
}

static void ppe_cake_destroy(struct ppe *ppe, enum ppe_shape_dir dir)
{
	struct ppe_tc_cake *c = &ppe->tc->cakes[dir];

	ppe_cake_stop(ppe, dir);
	c->used = false;
	if (dir == PPE_SHAPE_UP)
		c->port = NULL;
}

static int ppe_cake_replace(struct ppe *ppe, enum ppe_shape_dir dir,
			    struct ppe_port *port,
			    const struct tc_cake_qopt_offload *opt)
{
	struct ppe_tc_cake *c = &ppe->tc->cakes[dir];
	struct ppe_shape_conf conf;
	struct ppe_shape_stats st;
	int ret;

	if (opt->parent != TC_H_ROOT) {
		NL_SET_ERR_MSG(opt->extack, "the switch takes over a root qdisc");
		return -EOPNOTSUPP;
	}
	if (dir == PPE_SHAPE_UP && c->used && c->port != port) {
		NL_SET_ERR_MSG(opt->extack, "another port is shaped already");
		return -EBUSY;
	}

	ret = ppe_cake_conf(&opt->set, &conf, opt->extack);
	if (ret) {
		ppe_cake_destroy(ppe, dir);
		return ret;
	}

	/* Another cake is about to go. What was sent is not this one's. */
	if (c->used && c->handle != opt->handle && c->on) {
		c->qstats->backlog -= c->told.waiting;
		ppe_cake_count(ppe, dir, &c->told);
		c->told.waiting = 0;
		ppe_shape_get_stats(ppe, dir, &st);
		c->before = st.sum;
	}
	c->used = true;
	c->handle = opt->handle;
	c->conf = conf;
	c->tin_mode = opt->set.tin_mode;
	c->qstats = opt->set.qstats;
	if (port)
		c->port = port;

	ret = ppe_cake_start(ppe, dir, opt->extack);
	if (ret)
		ppe_cake_destroy(ppe, dir);

	return ret;
}

static void ppe_cake_stats(struct ppe *ppe, enum ppe_shape_dir dir,
			   const struct tc_qopt_offload_stats *to)
{
	struct ppe_tc_told now, *was = &ppe->tc->cakes[dir].told;

	ppe_cake_count(ppe, dir, &now);
	_bstats_update(to->bstats, now.bytes - was->bytes,
		       now.packets - was->packets);
	to->qstats->drops += now.drops - was->drops;
	to->qstats->backlog += now.waiting - was->waiting;
	*was = now;
}

/*
 * Tin of a class of the switch. They have the same numbers, but diffserv3 has none
 * for video and voice in its place.
 */
static unsigned int ppe_cake_tin(const struct ppe_tc_cake *c, unsigned int i)
{
	if (c->tin_mode == CAKE_DIFFSERV_BESTEFFORT)
		return PPE_CLASS_BEST_EFFORT;
	if (c->tin_mode == CAKE_DIFFSERV_DIFFSERV3)
		return i == PPE_CLASS_VIDEO ? PPE_CLASS_BEST_EFFORT :
		       min(i, PPE_CLASS_VIDEO);

	return i;
}

static void ppe_cake_xstats(struct ppe *ppe, enum ppe_shape_dir dir,
			    struct tc_cake_xstats *x)
{
	const struct ppe_tc_cake *c = &ppe->tc->cakes[dir];
	struct ppe_shape_stats st;
	unsigned int i, tin;

	ppe_shape_get_stats(ppe, dir, &st);
	for (i = 0; i <= PPE_SHAPE_CLASSES; i++) {
		tin = ppe_cake_tin(c, i);
		x[tin].bytes += st.sum.bytes[i] - c->before.bytes[i];
		x[tin].packets += st.sum.packets[i] - c->before.packets[i];
		x[tin].marks += st.sum.marks[i] - c->before.marks[i];
		x[tin].drops += st.sum.drops[i] - c->before.drops[i];
		x[tin].avg_delay = max(x[tin].avg_delay, st.delay[i]);
		x[tin].peak_delay = max(x[tin].peak_delay, st.peak[i]);
	}
	x[PPE_CLASS_BEST_EFFORT].backlog = st.waiting;
	x[PPE_CLASS_BEST_EFFORT].drops += st.sum.full - c->before.full;
	x[PPE_CLASS_BEST_EFFORT].bulk_flows = st.bulk;
}

static int ppe_tc_cake(struct ppe *ppe, enum ppe_shape_dir dir,
		       struct ppe_port *port, struct tc_cake_qopt_offload *opt)
{
	struct ppe_tc_cake *c = &ppe->tc->cakes[dir];

	if (opt->command == TC_CAKE_REPLACE)
		return ppe_cake_replace(ppe, dir, port, opt);

	if (!c->used || c->handle != opt->handle || (port && c->port != port))
		return -EOPNOTSUPP;

	switch (opt->command) {
	case TC_CAKE_DESTROY:
		ppe_cake_destroy(ppe, dir);
		return 0;
	case TC_CAKE_STATS:
		if (!c->on)
			return -EOPNOTSUPP;
		ppe_cake_stats(ppe, dir, &opt->stats);
		return 0;
	case TC_CAKE_XSTATS:
		if (!c->on)
			return -EOPNOTSUPP;
		ppe_cake_xstats(ppe, dir, opt->xstats);
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* The rule that has ppe-in0 shape what arrives at a port */

static bool ppe_tc_to_in(const struct ppe_tc *tc,
			 const struct tc_cls_matchall_offload *f)
{
	const struct flow_action *action;

	if (f->command != TC_CLSMATCHALL_REPLACE)
		return f->cookie == tc->redirect;
	action = &f->rule->action;

	return flow_offload_has_one_action(action) &&
	       action->entries[0].id == FLOW_ACTION_REDIRECT &&
	       action->entries[0].dev == tc->in;
}

static int ppe_tc_redirect(struct ppe *ppe, struct ppe_port *port,
			   const struct tc_cls_matchall_offload *f)
{
	struct netlink_ext_ack *extack = f->common.extack;
	struct ppe_tc *tc = ppe->tc;

	if (f->common.protocol != htons(ETH_P_ALL)) {
		NL_SET_ERR_MSG(extack, "the switch shapes all that arrives, not one protocol");
		return -EOPNOTSUPP;
	}
	/* A block that ports share comes with one rule for all of them. */
	if (tc->redirect && (tc->redirect != f->cookie ||
			     tc->cakes[PPE_SHAPE_DOWN].port != port)) {
		NL_SET_ERR_MSG(extack, "another port is redirected already");
		return -EBUSY;
	}

	tc->redirect = f->cookie;
	tc->cakes[PPE_SHAPE_DOWN].port = port;
	/* In software the rule does it by itself. */
	ppe_in_attach(tc->in, f->common.skip_sw ? port : NULL);
	ppe_cake_start(ppe, PPE_SHAPE_DOWN, extack);

	return 0;
}

static int ppe_tc_matchall(struct ppe *ppe, struct ppe_port *port,
			   const struct tc_cls_matchall_offload *f)
{
	struct ppe_tc *tc = ppe->tc;

	switch (f->command) {
	case TC_CLSMATCHALL_REPLACE:
		return ppe_tc_redirect(ppe, port, f);
	case TC_CLSMATCHALL_DESTROY:
		if (f->cookie != tc->redirect ||
		    tc->cakes[PPE_SHAPE_DOWN].port != port)
			return -ENOENT;
		ppe_cake_stop(ppe, PPE_SHAPE_DOWN);
		ppe_in_attach(tc->in, NULL);
		tc->cakes[PPE_SHAPE_DOWN].port = NULL;
		tc->redirect = 0;
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* Forget a rule that the kernel carries out, and know of another one. */
static void ppe_tc_rule(struct ppe_tc *tc, const struct net_device *dev,
			bool out, enum tc_setup_type type, unsigned long gone,
			unsigned long comes)
{
	struct ppe_tc_rule *r;

	list_for_each_entry(r, &tc->rules, list) {
		if (r->type != type || r->dev != dev || r->out != out ||
		    (r->cookie != gone && r->cookie != comes))
			continue;
		list_del(&r->list);
		kfree(r);
		break;
	}
	if (!comes)
		return;

	/* Without memory for that a flow may pass the rule by. */
	r = kmalloc_obj(*r);
	if (!r)
		return;
	*r = (struct ppe_tc_rule) {
		.type = type,
		.cookie = comes,
		.dev = dev,
		.out = out,
	};
	list_add(&r->list, &tc->rules);
}

/* The switch does not do that. If the kernel does, it has to see the frames. */
static void ppe_tc_refuse(struct ppe_tc *tc, const struct net_device *dev,
			  bool out, enum tc_setup_type type, void *data)
{
	const struct tc_cls_matchall_offload *all = data;
	const struct flow_cls_offload *flower = data;
	const struct tc_cls_u32_offload *u32_ = data;
	const struct tc_cls_bpf_offload *bpf = data;
	unsigned long gone = 0, comes = 0;

	switch (type) {
	case TC_SETUP_CLSMATCHALL:
		if (all->command == TC_CLSMATCHALL_REPLACE)
			comes = all->cookie;
		else if (all->command == TC_CLSMATCHALL_DESTROY)
			gone = all->cookie;
		break;
	case TC_SETUP_CLSFLOWER:
		if (flower->command == FLOW_CLS_REPLACE)
			comes = flower->cookie;
		else if (flower->command == FLOW_CLS_DESTROY)
			gone = flower->cookie;
		break;
	case TC_SETUP_CLSU32:
		if (u32_->command == TC_CLSU32_NEW_KNODE ||
		    u32_->command == TC_CLSU32_REPLACE_KNODE)
			comes = u32_->knode.handle;
		else if (u32_->command == TC_CLSU32_DELETE_KNODE)
			gone = u32_->knode.handle;
		break;
	case TC_SETUP_CLSBPF:
		if (bpf->command != TC_CLSBPF_OFFLOAD)
			return;
		comes = (unsigned long)bpf->prog;
		gone = (unsigned long)bpf->oldprog;
		break;
	default:
		return;
	}
	if (gone || comes)
		ppe_tc_rule(tc, dev, out, type, gone, comes);
}

static int ppe_tc_block_cb(enum tc_setup_type type, void *data, void *priv)
{
	struct ppe_port *port = priv;
	int ret = -EOPNOTSUPP;

	if (tc_cls_can_offload_and_chain0(port->dev, data)) {
		if (type == TC_SETUP_CLSFLOWER)
			ret = ppe_rule_flower(port, data);
		else if (type == TC_SETUP_CLSMATCHALL)
			ret = ppe_tc_to_in(port->ppe->tc, data) ?
			      ppe_tc_matchall(port->ppe, port, data) :
			      ppe_rule_matchall(port, data, false);
	}
	if (ret)
		ppe_tc_refuse(port->ppe->tc, port->dev, false, type, data);
	ppe_tc_flows(port->ppe);

	return ret;
}

static int ppe_tc_block_out_cb(enum tc_setup_type type, void *data, void *priv)
{
	struct ppe_port *port = priv;
	int ret = -EOPNOTSUPP;

	if (type == TC_SETUP_CLSMATCHALL &&
	    tc_cls_can_offload_and_chain0(port->dev, data))
		ret = ppe_rule_matchall(port, data, true);
	else if (type == TC_SETUP_CLSFLOWER)
		NL_SET_ERR_MSG(((struct flow_cls_offload *)data)->common.extack,
			       "the switch does not tell apart what leaves");
	if (ret)
		ppe_tc_refuse(port->ppe->tc, port->dev, true, type, data);
	ppe_tc_flows(port->ppe);

	return ret;
}

static int ppe_tc_block(struct ppe *ppe, struct ppe_port *port,
			struct flow_block_offload *f)
{
	bool out = f->binder_type == FLOW_BLOCK_BINDER_TYPE_CLSACT_EGRESS;

	return flow_block_cb_setup_simple(f, &ppe->tc->blocks,
					  out ? ppe_tc_block_out_cb :
						ppe_tc_block_cb,
					  port, port, !out);
}

/*
 * The rules of a bond are for all its ports, also for those that it gets later.
 * They stay with the kernel. A rule for a port of a bond can be the switch's.
 */
static int ppe_tc_bond_cb(enum tc_setup_type type, void *data, void *priv)
{
	const struct ppe_tc_bond *b = priv;

	ppe_tc_refuse(b->ppe->tc, b->dev, false, type, data);
	ppe_tc_flows(b->ppe);

	return -EOPNOTSUPP;
}

static int ppe_tc_bond_out_cb(enum tc_setup_type type, void *data, void *priv)
{
	const struct ppe_tc_bond *b = priv;

	ppe_tc_refuse(b->ppe->tc, b->dev, true, type, data);
	ppe_tc_flows(b->ppe);

	return -EOPNOTSUPP;
}

static void ppe_tc_bond_release(void *priv)
{
	const struct ppe_tc_bond *b = priv;

	ppe_tc_rule(b->ppe->tc, b->dev, b->out, TC_SETUP_BLOCK,
		    (unsigned long)b, 0);
	ppe_tc_flows(b->ppe);
	kfree(b);
}

static int ppe_tc_bond_setup(struct net_device *dev, struct Qdisc *sch,
			     void *priv, enum tc_setup_type type,
			     void *type_data, void *data,
			     void (*cleanup)(struct flow_block_cb *cb))
{
	struct flow_block_offload *f = type_data;
	struct ppe_tc_bond *b;
	struct flow_block_cb *cb;
	struct ppe *ppe = priv;
	flow_setup_cb_t *rules;

	if (type != TC_SETUP_BLOCK || !dev || !netif_is_lag_master(dev))
		return -EOPNOTSUPP;

	switch (f->binder_type) {
	case FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS:
		rules = ppe_tc_bond_cb;
		break;
	case FLOW_BLOCK_BINDER_TYPE_CLSACT_EGRESS:
		rules = ppe_tc_bond_out_cb;
		break;
	default:
		return -EOPNOTSUPP;
	}

	switch (f->command) {
	case FLOW_BLOCK_BIND:
		b = kmalloc_obj(*b);
		if (!b)
			return -ENOMEM;
		*b = (struct ppe_tc_bond) {
			.ppe = ppe,
			.dev = dev,
			.out = rules == ppe_tc_bond_out_cb,
		};
		cb = flow_indr_block_cb_alloc(rules, dev, b,
					      ppe_tc_bond_release, f, dev, sch,
					      data, ppe, cleanup);
		if (IS_ERR(cb)) {
			kfree(b);
			return PTR_ERR(cb);
		}
		flow_block_cb_add(cb, f);
		list_add(&cb->driver_list, &ppe->tc->blocks);

		/*
		 * A block from before the driver was there comes without a name,
		 * and nobody tells its rules.
		 */
		if (!f->block)
			ppe_tc_rule(ppe->tc, dev, b->out, TC_SETUP_BLOCK, 0,
				    (unsigned long)b);
		return 0;
	case FLOW_BLOCK_UNBIND:
		cb = flow_block_cb_lookup(f->block, rules, dev);
		if (!cb)
			return -ENOENT;
		flow_indr_block_cb_remove(cb, f);
		list_del(&cb->driver_list);
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/**
 * ppe_tc_setup() - do what tc asks for
 * @ppe: the packet engine
 * @dir: PPE_SHAPE_UP for a port, PPE_SHAPE_DOWN for ppe-in0
 * @port: the port, or NULL
 * @type: what it is about
 * @data: the details
 *
 * Return: 0 or an error.
 */
int ppe_tc_setup(struct ppe *ppe, enum ppe_shape_dir dir, struct ppe_port *port,
		 enum tc_setup_type type, void *data)
{
	const struct tc_root_qopt_offload *root = data;
	const struct tc_query_caps_base *query = data;
	bool was;
	int ret;

	switch (type) {
	case TC_QUERY_CAPS:
		if (query->type != TC_SETUP_QDISC_MQPRIO)
			return -EOPNOTSUPP;
		((struct tc_mqprio_caps *)query->caps)->validate_queue_counts = true;
		return 0;
	case TC_SETUP_QDISC_CAKE:
		was = ppe->tc->cakes[dir].on;
		ret = ppe_tc_cake(ppe, dir, port, data);
		/* A new one that takes over from another is not the root yet. */
		if (!was || !ppe->tc->cakes[dir].on)
			ppe_tc_flows(ppe);
		return ret;
	case TC_SETUP_ROOT_QDISC:
		if (!port || root->ingress)
			return 0;
		ppe->tc->root[port->id] = root->handle;
		ppe_qdisc_setup(port, type, data);
		ppe_tc_flows(ppe);
		return 0;
	case TC_SETUP_BLOCK:
		if (!port)
			return -EOPNOTSUPP;
		return ppe_tc_block(ppe, port, data);
	case TC_SETUP_QDISC_TBF:
	case TC_SETUP_QDISC_ETS:
	case TC_SETUP_QDISC_PRIO:
	case TC_SETUP_QDISC_MQPRIO:
		if (!port)
			return -EOPNOTSUPP;
		ret = ppe_qdisc_setup(port, type, data);
		ppe_tc_flows(ppe);
		return ret;
	default:
		return -EOPNOTSUPP;
	}
}

/* May the port have this MTU? What is shaped on its way in has to fit the loop. */
bool ppe_tc_mtu(const struct ppe_port *port, int mtu)
{
	const struct ppe_tc_cake *c = &port->ppe->tc->cakes[PPE_SHAPE_DOWN];

	return !c->on || c->port != port || mtu <= PPE_TC_MTU;
}

/* What tc has in the switch for a port has to go before NETIF_F_HW_TC does. */
netdev_features_t ppe_tc_fix_features(const struct ppe_port *port,
				      netdev_features_t features)
{
	const struct ppe_tc *tc = port->ppe->tc;

	if ((tc->redirect && tc->cakes[PPE_SHAPE_DOWN].port == port) ||
	    ppe_rule_any(port))
		features |= NETIF_F_HW_TC;

	return features;
}

/**
 * ppe_tc_features() - NETIF_F_HW_TC may be about to change
 * @ppe: the packet engine
 * @dir: as in ppe_tc_setup()
 * @port: the port, or NULL
 * @changed: features that change
 * @features: what they will be
 *
 * Without it tc does not say what happens to the qdiscs.
 */
void ppe_tc_features(struct ppe *ppe, enum ppe_shape_dir dir,
		     struct ppe_port *port, netdev_features_t changed,
		     netdev_features_t features)
{
	struct ppe_tc *tc = ppe->tc;
	const struct Qdisc *root;

	if (!(changed & NETIF_F_HW_TC))
		return;

	if (!(features & NETIF_F_HW_TC) && (!port || tc->cakes[dir].port == port))
		ppe_cake_destroy(ppe, dir);
	if (port) {
		root = rtnl_dereference(port->dev->qdisc);
		tc->root[port->id] = root ? root->handle : 0;
		tc->off &= ~BIT(port->id);
		if (!(features & NETIF_F_HW_TC))
			tc->off |= BIT(port->id);
		ppe_qdisc_forget(port, tc->root[port->id]);
	}
	ppe_tc_flows(ppe);
}

int ppe_tc_init(struct ppe *ppe)
{
	struct ppe_tc *tc;
	int ret;

	tc = devm_kzalloc(ppe->dev, sizeof(*tc), GFP_KERNEL);
	if (!tc)
		return -ENOMEM;
	INIT_LIST_HEAD(&tc->blocks);
	INIT_LIST_HEAD(&tc->rules);
	ppe->tc = tc;

	tc->in = ppe_in_create(ppe);
	if (IS_ERR(tc->in))
		return PTR_ERR(tc->in);

	ret = flow_indr_dev_register(ppe_tc_bond_setup, ppe);
	if (ret)
		unregister_netdev(tc->in);

	return ret;
}

/* The ports are gone, and their rules with them. */
void ppe_tc_exit(struct ppe *ppe)
{
	flow_indr_dev_unregister(ppe_tc_bond_setup, ppe, ppe_tc_bond_release);
	unregister_netdev(ppe->tc->in);
}
