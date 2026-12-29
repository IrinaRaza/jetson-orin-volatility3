// SPDX-License-Identifier: GPL-2.0
/*
 * lab_integrity_demo: a lab test object for the kernel integrity checks of the Jetson plugins.
 * It has no function of its own. It exists to be found.
 *
 * It applies three techniques that real kernel rootkits use, each in its smallest form:
 *   1. it registers one netfilter hook (IPv4, pre-routing) that returns NF_ACCEPT at once;
 *   2. it registers one keyboard notifier that returns NOTIFY_OK at once;
 *   3. it removes itself from the kernel's module list (it stays in sysfs and in the module tree).
 *
 * Both callbacks are pure pass-throughs: no packet and no key is read, kept or printed, and nothing
 * is collected, logged, written to disk or sent anywhere. There is no persistence and no exit
 * function; the changes last until the next reboot. The independent record for the check comes from
 * outside the module: /sys/module/lab_integrity_demo/sections/.text plus the symbol offsets of the
 * built .ko give the expected hook addresses.
 *
 * Use only on the throw-away sample system of the contest entry.
 */
#include <linux/init.h>
#include <linux/keyboard.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/notifier.h>
#include <net/net_namespace.h>

static unsigned int demo_nf_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	return NF_ACCEPT;
}

static int demo_kbd_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	return NOTIFY_OK;
}

static struct nf_hook_ops demo_nf_ops = {
	.hook = demo_nf_hook,
	.pf = NFPROTO_IPV4,
	.hooknum = NF_INET_PRE_ROUTING,
	.priority = NF_IP_PRI_FIRST,
};

static struct notifier_block demo_kbd_nb = {
	.notifier_call = demo_kbd_notify,
};

static int __init demo_init(void)
{
	int err;

	err = nf_register_net_hook(&init_net, &demo_nf_ops);
	if (err)
		return err;
	err = register_keyboard_notifier(&demo_kbd_nb);
	if (err) {
		nf_unregister_net_hook(&init_net, &demo_nf_ops);
		return err;
	}

	/* the technique: unlink from the module list, keep the sysfs entry and the module tree */
	list_del_rcu(&THIS_MODULE->list);
	return 0;
}

module_init(demo_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Harmless test module for the jetson.integrity checks");
