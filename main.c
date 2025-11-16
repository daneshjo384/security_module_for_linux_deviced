#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/time.h>
#include <linux/spinlock.h>

// ????? ?????? ???? ???? ???? IP
struct blacklist_entry {
    __be32 ip; // ????? ?? ???? ????
};

#define MAX_BLACKLIST_SIZE 100
static struct blacklist_entry blacklist[MAX_BLACKLIST_SIZE];
static int blacklist_count = 0;

// ??????? ???: ????? ???? ?? ?? ???? ?????
#define RATE_LIMIT_WINDOW_MS 1000
#define MAX_PACKETS_PER_WINDOW 10

struct rate_limit_entry {
    __be32 src_ip;
    unsigned long last_reset;
    int packet_count;
};

#define MAX_RATE_LIMIT_ENTRIES 100
static struct rate_limit_entry rate_limits[MAX_RATE_LIMIT_ENTRIES];
static DEFINE_SPINLOCK(rate_lock);

// ????? ????? ???? ????? ?????
static const char *blocked_keywords[] = {
    "malware",
    "attack",
    "exploit",
    NULL
};

// ???? ?????? IP ?? ???? ????
static bool is_ip_blacklisted(__be32 ip)
{
    int i;
    for (i = 0; i < blacklist_count; i++) {
        if (blacklist[i].ip == ip)
            return true;
    }
    return false;
}

// ???? ????? ??????? ???
static bool is_rate_limited(__be32 src_ip)
{
    struct rate_limit_entry *entry = NULL;
    int i;
    unsigned long flags;
    bool found = false;

    spin_lock_irqsave(&rate_lock, flags);

    for (i = 0; i < MAX_RATE_LIMIT_ENTRIES; i++) {
        if (rate_limits[i].src_ip == src_ip) {
            entry = &rate_limits[i];
            found = true;
            break;
        }
    }

    if (!found) {
        for (i = 0; i < MAX_RATE_LIMIT_ENTRIES; i++) {
            if (rate_limits[i].src_ip == 0) {
                rate_limits[i].src_ip = src_ip;
                rate_limits[i].last_reset = jiffies;
                rate_limits[i].packet_count = 1;
                spin_unlock_irqrestore(&rate_lock, flags);
                return false;
            }
        }
        spin_unlock_irqrestore(&rate_lock, flags);
        return true; // ???? ???? ????
    }

    unsigned long now = jiffies;
    unsigned long window = msecs_to_jiffies(RATE_LIMIT_WINDOW_MS);

    if (time_after(now, entry->last_reset + window)) {
        entry->last_reset = now;
        entry->packet_count = 1;
        spin_unlock_irqrestore(&rate_lock, flags);
        return false;
    } else {
        if (entry->packet_count >= MAX_PACKETS_PER_WINDOW) {
            spin_unlock_irqrestore(&rate_lock, flags);
            return true;
        } else {
            entry->packet_count++;
            spin_unlock_irqrestore(&rate_lock, flags);
            return false;
        }
    }
}

// ???? ????? ?????? ????
static bool contains_blocked_keyword(struct sk_buff *skb)
{
    struct tcphdr *tcph = tcp_hdr(skb);
    unsigned char *data = (unsigned char *)tcph + (tcph->doff * 4);
    int data_len = skb->len - ((void *)data - (void *)ip_hdr(skb));

    if (data_len <= 0) return false;

    const char **keyword = blocked_keywords;
    while (*keyword) {
        if (memmem(data, data_len, *keyword, strlen(*keyword)))
            return true;
        keyword++;
    }
    return false;
}

// ???? ???? Netfilter Hook
unsigned int hook_func_in(unsigned int hooknum,
                          struct sk_buff *skb,
                          const struct net_device *in,
                          const struct net_device *out,
                          int (*okfn)(struct sk_buff *))
{
    struct iphdr *iph;
    struct tcphdr *tcph;

    if (!skb)
        return NF_ACCEPT;

    iph = ip_hdr(skb);
    if (iph->protocol == IPPROTO_TCP) {
        tcph = tcp_hdr(skb);

        // 1. ????? ???? ????
        if (is_ip_blacklisted(iph->saddr)) {
            printk(KERN_WARNING "Security Module: Blocking packet from blacklisted IP: %pI4\n", &iph->saddr);
            return NF_DROP;
        }

        // 2. ????? ??????? ???
        if (is_rate_limited(iph->saddr)) {
            printk(KERN_WARNING "Security Module: Rate limit exceeded for IP: %pI4\n", &iph->saddr);
            return NF_DROP;
        }

        // 3. ????? ?????
        if (contains_blocked_keyword(skb)) {
            printk(KERN_WARNING "Security Module: Packet contains blocked keyword from %pI4\n", &iph->saddr);
            return NF_DROP;
        }
    }

    return NF_ACCEPT;
}

static struct nf_hook_ops nfin;

// ???? ???????? ?????
static int __init init_main(void)
{
    nfin.hook     = hook_func_in;
    nfin.hooknum  = NF_INET_PRE_ROUTING;
    nfin.pf       = PF_INET;
    nfin.priority = NF_IP_PRI_FIRST;
    nf_register_hook(&nfin);

    memset(blacklist, 0, sizeof(blacklist));
    memset(rate_limits, 0, sizeof(rate_limits));

    printk(KERN_INFO "Advanced Security Module Loaded\n");
    return 0;
}

// ???? ???? ?? ?????
static void __exit cleanup_main(void)
{
    nf_unregister_hook(&nfin);
    printk(KERN_INFO "Advanced Security Module Removed\n");
}

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Advanced Network Security Module with Blacklist, Rate Limiting, and Content Analysis");
MODULE_AUTHOR("Your Name");

module_init(init_main);
module_exit(cleanup_main);