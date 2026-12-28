#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>

/*
 * Frontier mosh-server UDP PMTUD helper (libmosh_nodf.so).
 *
 * mosh-server hardcodes IP_PMTUDISC_DO (DF=1) with ~1280-1300B UDP datagrams
 * and has no IP_RECVERR backoff handler. Over any MTU=1280 VPN tunnel
 * (WireGuard, AmneziaWG, Tailscale, WARP, IPsec) where max UDP payload is
 * 1252 bytes, every full-screen TUI frame >1252B is blackholed forever.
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
