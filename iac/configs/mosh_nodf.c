#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>

/*
 * Frontier mosh-server UDP PMTUD helper (libmosh_nodf.so).
 *
 * Older distro mosh-server (< 1.4) sets IP_PMTUDISC_DO (DF=1) on ~1280-1300B
 * UDP datagrams without IP_RECVERR backoff, blackholing frames >1252B across
 * MTU=1280 VPN tunnels (WireGuard, AmneziaWG, Tailscale, WARP, IPsec). Newer
 * mosh 1.4.0 sets IP_PMTUDISC_DONT upstream; this interposer guarantees
 * IP_PMTUDISC_DONT (DF=0) across all supported Linux distro Mosh versions.
 *
 * Preloaded strictly on mosh-server:
 *  1) Constructor resolves real setsockopt and strips LD_PRELOAD before main()
 *     so child shells/tmux/claude never inherit LD_PRELOAD.
 *  2) Interposes setsockopt(IP_MTU_DISCOVER) to IP_PMTUDISC_DONT (DF=0) so
 *     1280-1400B Mosh datagrams fragment cleanly across MTU=1280 VPN links.
 */
static int (*real_setsockopt)(int, int, int, const void *, socklen_t) = NULL;

__attribute__((constructor))
static void frontier_mosh_nodf_init(void) {
    real_setsockopt = (int (*)(int, int, int, const void *, socklen_t))dlsym(RTLD_NEXT, "setsockopt");
    unsetenv("LD_PRELOAD");
}

int setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    if (!real_setsockopt) {
        real_setsockopt = (int (*)(int, int, int, const void *, socklen_t))dlsym(RTLD_NEXT, "setsockopt");
        if (!real_setsockopt) {
            errno = ENOSYS;
            return -1;
        }
    }
#ifdef IP_MTU_DISCOVER
    if (level == IPPROTO_IP && optname == IP_MTU_DISCOVER && optval && optlen >= (socklen_t)sizeof(int)) {
        int dont = IP_PMTUDISC_DONT;
        return real_setsockopt(fd, level, optname, &dont, (socklen_t)sizeof(dont));
    }
#endif
#ifdef IPV6_MTU_DISCOVER
    if (level == IPPROTO_IPV6 && optname == IPV6_MTU_DISCOVER && optval && optlen >= (socklen_t)sizeof(int)) {
        int dont6 = IPV6_PMTUDISC_DONT;
        return real_setsockopt(fd, level, optname, &dont6, (socklen_t)sizeof(dont6));
    }
#endif
    return real_setsockopt(fd, level, optname, optval, optlen);
}
