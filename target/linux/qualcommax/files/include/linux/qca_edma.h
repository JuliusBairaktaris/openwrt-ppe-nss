/* SPDX-License-Identifier: GPL-2.0-or-later OR MIT */
/* The Qualcomm EDMA conduit and the PPE switch behind it. */

#ifndef __LINUX_QCA_EDMA_H
#define __LINUX_QCA_EDMA_H

#include <linux/netdevice.h>

struct dsa_switch;

/* The CPU-port queues the switch puts the frames of its flows on for
 * flow_xmit: three bands of four, laid out as queues 0-11, which carry the
 * rest of the CPU port's traffic.
 */
#define QCA_EDMA_FLOW_QUEUE	16
#define QCA_EDMA_FLOW_QUEUES	12

/**
 * struct qca_edma_switch_ops - what the switch behind the conduit provides
 * @flow_xmit: send on a frame the switch routed to the CPU port on flow
 *	@flow, finished; returns false to leave it to the receive path
 */
struct qca_edma_switch_ops {
	bool (*flow_xmit)(struct dsa_switch *ds, struct sk_buff *skb, u32 flow);
};

int qca_edma_switch_register(struct net_device *conduit, struct dsa_switch *ds,
			     const struct qca_edma_switch_ops *ops);
void qca_edma_switch_unregister(struct net_device *conduit);
netdev_tx_t qca_edma_port_xmit(struct sk_buff *skb, struct net_device *conduit,
			       unsigned int port);
/* The service code of a frame the host sends out of a named switch port. The
 * host has already forwarded it, so the switch programs the code to keep it
 * out of the flow lookup.
 */
#define QCA_EDMA_SC_PORT_TX	18

#endif
