// SPDX-License-Identifier: GPL-2.0

#include <linux/module.h>
#include <linux/netlink.h>
#include <net/genetlink.h>

#include "bridge.h"

enum cilux_cmd {
	CILUX_CMD_UNSPEC,
	CILUX_CMD_PING,
	CILUX_CMD_GET_CAPS,
	CILUX_CMD_GET_STATE,
	CILUX_CMD_SET_TRACE_MASK,
	CILUX_CMD_CLEAR_EVENTS,
};

enum cilux_attr {
	CILUX_A_UNSPEC,
	CILUX_A_TRACE_MASK,
	CILUX_A_SUPPORTED_MASK,
	CILUX_A_DROP_COUNT,
	CILUX_A_EVENT_COUNT,
	CILUX_A_RING_CAPACITY,
	CILUX_A_STATUS,
	__CILUX_A_MAX,
};

#define CILUX_A_MAX (__CILUX_A_MAX - 1)

static const struct nla_policy cilux_policy[CILUX_A_MAX + 1] = {
	[CILUX_A_TRACE_MASK] = { .type = NLA_U32 },
};

static struct genl_family cilux_family;

static struct sk_buff *cilux_reply_skb(struct genl_info *info, u8 cmd, void **hdr_out)
{
	struct sk_buff *skb;
	void *hdr;

	skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!skb)
		return NULL;

	hdr = genlmsg_put_reply(skb, info, &cilux_family, 0, cmd);
	if (!hdr) {
		nlmsg_free(skb);
		return NULL;
	}

	*hdr_out = hdr;
	return skb;
}

static int cilux_send_reply(struct sk_buff *skb, void *hdr, struct genl_info *info)
{
	genlmsg_end(skb, hdr);
	return genlmsg_reply(skb, info);
}

static int cilux_ping(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;

	reply = cilux_reply_skb(info, CILUX_CMD_PING, &hdr);

	if (!reply)
		return -ENOMEM;

	if (nla_put_u32(reply, CILUX_A_STATUS, 1))
		goto err;

	return cilux_send_reply(reply, hdr, info);

err:
	nlmsg_free(reply);
	return -EMSGSIZE;
}

static int cilux_get_caps(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;

	reply = cilux_reply_skb(info, CILUX_CMD_GET_CAPS, &hdr);

	if (!reply)
		return -ENOMEM;

	if (nla_put_u32(reply, CILUX_A_SUPPORTED_MASK,
			cilux_rust_get_supported_mask()) ||
	    nla_put_u32(reply, CILUX_A_RING_CAPACITY,
			cilux_rust_get_ring_capacity()))
		goto err;

	return cilux_send_reply(reply, hdr, info);

err:
	nlmsg_free(reply);
	return -EMSGSIZE;
}

static int cilux_get_state(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;

	reply = cilux_reply_skb(info, CILUX_CMD_GET_STATE, &hdr);

	if (!reply)
		return -ENOMEM;

	if (nla_put_u32(reply, CILUX_A_TRACE_MASK,
			cilux_rust_get_trace_mask()) ||
	    nla_put_u32(reply, CILUX_A_SUPPORTED_MASK,
			cilux_rust_get_supported_mask()) ||
	    nla_put_u32(reply, CILUX_A_DROP_COUNT,
			cilux_rust_get_drop_count()) ||
	    nla_put_u32(reply, CILUX_A_EVENT_COUNT,
			cilux_rust_get_event_count()) ||
	    nla_put_u32(reply, CILUX_A_RING_CAPACITY,
			cilux_rust_get_ring_capacity()))
		goto err;

	return cilux_send_reply(reply, hdr, info);

err:
	nlmsg_free(reply);
	return -EMSGSIZE;
}

static int cilux_set_trace_mask(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	u32 trace_mask;
	int ret;
	void *hdr;

	if (!info->attrs[CILUX_A_TRACE_MASK])
		return -EINVAL;

	trace_mask = nla_get_u32(info->attrs[CILUX_A_TRACE_MASK]);
	ret = cilux_rust_set_trace_mask(trace_mask);
	if (ret)
		return ret;

	reply = cilux_reply_skb(info, CILUX_CMD_SET_TRACE_MASK, &hdr);
	if (!reply)
		return -ENOMEM;

	if (nla_put_u32(reply, CILUX_A_TRACE_MASK,
			cilux_rust_get_trace_mask()))
		goto err;

	return cilux_send_reply(reply, hdr, info);

err:
	nlmsg_free(reply);
	return -EMSGSIZE;
}

static int cilux_clear_events(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *reply;
	void *hdr;

	reply = cilux_reply_skb(info, CILUX_CMD_CLEAR_EVENTS, &hdr);

	if (!reply)
		return -ENOMEM;

	cilux_rust_clear_events();
	if (nla_put_u32(reply, CILUX_A_EVENT_COUNT,
			cilux_rust_get_event_count()))
		goto err;

	return cilux_send_reply(reply, hdr, info);

err:
	nlmsg_free(reply);
	return -EMSGSIZE;
}

static const struct genl_small_ops cilux_ops[] = {
	{
		.cmd = CILUX_CMD_PING,
		.doit = cilux_ping,
	},
	{
		.cmd = CILUX_CMD_GET_CAPS,
		.doit = cilux_get_caps,
	},
	{
		.cmd = CILUX_CMD_GET_STATE,
		.doit = cilux_get_state,
	},
	{
		.cmd = CILUX_CMD_SET_TRACE_MASK,
		.doit = cilux_set_trace_mask,
	},
	{
		.cmd = CILUX_CMD_CLEAR_EVENTS,
		.doit = cilux_clear_events,
	},
};

static struct genl_family cilux_family __ro_after_init = {
	.name = "cilux",
	.version = 1,
	.maxattr = CILUX_A_MAX,
	.module = THIS_MODULE,
	.small_ops = cilux_ops,
	.n_small_ops = ARRAY_SIZE(cilux_ops),
	.policy = cilux_policy,
};

int cilux_genl_init(void)
{
	return genl_register_family(&cilux_family);
}

void cilux_genl_exit(void)
{
	genl_unregister_family(&cilux_family);
}
