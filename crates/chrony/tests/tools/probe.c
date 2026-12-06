/*
 * probe.c - run chrony's library functions and print what they did, linked with the
 * C reference's own objects; the port's chrony-probe does the same with the Rust
 * modules, and the tests compare the two.
 *
 * 20261206 - Created by Claude (claude.ai, Anthropic) - scottfk
 *
 * Usage:
 *   probe conf [-R] [-c] [-p] [-d UID:GID] [-a] [-f FILE | LINE...]
 *       CNF_Initialise, read the file (or parse the lines), print every value the
 *       getters return, then add the sources, refclocks, broadcasts and access
 *       restrictions through stubs that print their arguments; with PROBE_RELOAD set,
 *       run it with system() and reload the source directories (PROBE_RELOAD2: again).
 *       -d creates the directories, -a checks read-only access.
 *   probe keys FILE ID...
 *       load the keyfile and print what the KEY_ functions say about each id.
 *   probe util < COMMANDS
 *       one function call per input line (see run_util()).
 *
 * Doubles are printed with %.17g, so equal output means equal bits.
 */

#include "config.h"
#include "sysincl.h"

#include "addressing.h"
#include "array.h"
#include "cmdparse.h"
#include "conf.h"
#include "keys.h"
#include "logging.h"
#include "memory.h"
#include "nameserv.h"
#include "ntp_sources.h"
#include "refclock.h"
#include "util.h"

/* ---- stubs for the modules conf.c hands its results to ---- */

static uint32_t next_conf_id = 1;

static void
print_params(const SourceParameters *p)
{
  printf("  minpoll=%d maxpoll=%d connectivity=%d auto_offline=%d presend=%d burst=%d"
         " iburst=%d minstratum=%d polltarget=%d version=%d maxsources=%d minsamples=%d"
         " maxsamples=%d maxunreach=%d filter=%d xleave=%d sel=%d nts=%d ntsport=%d"
         " maxntsretry=%d copy=%d extfields=%d key=%u certset=%u\n",
         p->minpoll, p->maxpoll, (int)p->connectivity, p->auto_offline, p->presend_minpoll,
         p->burst, p->iburst, p->min_stratum, p->poll_target, p->version, p->max_sources,
         p->min_samples, p->max_samples, p->max_unreach, p->filter_length, p->interleaved,
         p->sel_options, p->nts, p->nts_port, p->max_nts_retry, p->copy, p->ext_fields,
         p->authkey, p->cert_set);
  printf("  maxdelay=%.17g maxdelayratio=%.17g maxdelaydevratio=%.17g maxdelayquant=%.17g"
         " mindelay=%.17g asymmetry=%.17g offset=%.17g\n",
         p->max_delay, p->max_delay_ratio, p->max_delay_dev_ratio, p->max_delay_quant,
         p->min_delay, p->asymmetry, p->offset);
}

NSR_Status
NSR_AddSource(NTP_Remote_Address *remote_addr, NTP_Source_Type type,
              SourceParameters *params, uint32_t *conf_id)
{
  printf("NSR_AddSource %s port=%d type=%d\n", UTI_IPToString(&remote_addr->ip_addr),
         remote_addr->port, (int)type);
  print_params(params);
  if (conf_id)
    *conf_id = next_conf_id++;
  return NSR_Success;
}

NSR_Status
NSR_AddSourceByName(char *name, int family, int port, int pool, NTP_Source_Type type,
                    SourceParameters *params, uint32_t *conf_id)
{
  NSR_Status s;

  if (!strncmp(name, "unresolved", 10))
    s = NSR_UnresolvedName;
  else if (!strncmp(name, "invalid", 7))
    s = NSR_InvalidName;
  else if (!strncmp(name, "inuse", 5))
    s = NSR_AlreadyInUse;
  else
    s = NSR_Success;

  printf("NSR_AddSourceByName %s family=%d port=%d pool=%d type=%d -> %d", name, family,
         port, pool, (int)type, (int)s);
  if (conf_id && (s == NSR_Success || s == NSR_UnresolvedName)) {
    *conf_id = next_conf_id++;
    printf(" id=%u", *conf_id);
  }
  printf("\n");
  print_params(params);
  return s;
}

void
NSR_RemoveSourcesById(uint32_t conf_id)
{
  printf("NSR_RemoveSourcesById %u\n", conf_id);
}

void
NSR_ResolveSources(void)
{
  printf("NSR_ResolveSources\n");
}

const char *
NSR_StatusToString(NSR_Status status)
{
  switch (status) {
    case NSR_Success: return "Success";
    case NSR_NoSuchSource: return "No such source";
    case NSR_AlreadyInUse: return "Already in use";
    case NSR_TooManySources: return "Too many sources";
    case NSR_InvalidAF: return "Invalid address";
    case NSR_InvalidName: return "Invalid name";
    case NSR_UnresolvedName: return "Unresolved name";
    default: return "?";
  }
}

int
RCL_AddRefclock(RefclockParameters *p)
{
  printf("RCL_AddRefclock %s %s dpoll=%d poll=%d optional=%d filter=%d local=%d pps=%d"
         " rate=%d minsamples=%d maxsamples=%d maxunreach=%d sel=%d maxlockage=%d"
         " stratum=%d tai=%d refid=%08x lock=%08x offset=%.17g delay=%.17g"
         " precision=%.17g maxdispersion=%.17g width=%.17g\n",
         p->driver_name, p->driver_parameter, p->driver_poll, p->poll, p->optional,
         p->filter_length, p->local, p->pps_forced, p->pps_rate, p->min_samples,
         p->max_samples, p->max_unreach, p->sel_options, p->max_lock_age, p->stratum,
         p->tai, p->ref_id, p->lock_ref_id, p->offset, p->delay, p->precision,
         p->max_dispersion, p->pulse_width);
  return 1;
}

void
NCR_AddBroadcastDestination(NTP_Remote_Address *addr, int interval)
{
  printf("NCR_AddBroadcastDestination %s port=%d interval=%d\n",
         UTI_IPToString(&addr->ip_addr), addr->port, interval);
}

static int
add_restriction(const char *who, IPAddr *ip, int bits, int allow, int all)
{
  printf("%s %s family=%d bits=%d allow=%d all=%d\n", who, UTI_IPToString(ip), ip->family,
         bits, allow, all);
  /* As the real ones: a subnet longer than the address is bad. */
  if ((ip->family == IPADDR_INET4 && bits > 32) || (ip->family == IPADDR_INET6 && bits > 128))
    return 0;
  return 1;
}

int
NCR_AddAccessRestriction(IPAddr *ip_addr, int subnet_bits, int allow, int all)
{
  return add_restriction("NCR_AddAccessRestriction", ip_addr, subnet_bits, allow, all);
}

int
CAM_AddAccessRestriction(IPAddr *ip_addr, int subnet_bits, int allow, int all)
{
  return add_restriction("CAM_AddAccessRestriction", ip_addr, subnet_bits, allow, all);
}

void
SCK_GetAnyLocalIPAddress(int family, IPAddr *local_addr)
{
  local_addr->family = family;
  if (family == IPADDR_INET4)
    local_addr->addr.in4 = INADDR_ANY;
  else if (family == IPADDR_INET6)
    memcpy(&local_addr->addr.in6, &in6addr_any, sizeof (local_addr->addr.in6));
}

void
SCK_GetLoopbackIPAddress(int family, IPAddr *local_addr)
{
  local_addr->family = family;
  if (family == IPADDR_INET4)
    local_addr->addr.in4 = INADDR_LOOPBACK;
  else if (family == IPADDR_INET6)
    memcpy(&local_addr->addr.in6, &in6addr_loopback, sizeof (local_addr->addr.in6));
}

int
SCK_IPSockAddrToSockaddr(IPSockAddr *ip_sa, struct sockaddr *sa, int sa_length)
{
  abort();
}

/* ---- conf ---- */

static const char *
s(const char *x)
{
  return x ? x : "(null)";
}

static void
dump_conf(void)
{
  int i, a, b, c, d;
  double x, y, z, w, v;
  char *p, *q;
  IPAddr ip;
  ARR_Instance arr;
  CNF_HwTsInterface *iface;
  const char **paths;
  uint32_t *ids;

  printf("ntpport %d\n", CNF_GetNTPPort());
  printf("acquisitionport %d\n", CNF_GetAcquisitionPort());
  p = CNF_GetDriftFile(&i);
  printf("driftfile %s interval=%d\n", s(p), i);
  printf("logbanner %d\n", CNF_GetLogBanner());
  printf("logdir %s\n", s(CNF_GetLogDir()));
  printf("dumpdir %s\n", s(CNF_GetDumpDir()));
  a = CNF_GetLogMeasurements(&b);
  printf("log measurements=%d raw=%d selection=%d statistics=%d tracking=%d rtc=%d"
         " refclocks=%d tempcomp=%d\n", a, b, CNF_GetLogSelection(), CNF_GetLogStatistics(),
         CNF_GetLogTracking(), CNF_GetLogRtc(), CNF_GetLogRefclocks(), CNF_GetLogTempComp());
  printf("keyfile %s\n", s(CNF_GetKeysFile()));
  printf("rtcautotrim %.17g\n", CNF_GetRtcAutotrim());
  printf("rtcfile %s\n", s(CNF_GetRtcFile()));
  printf("rtcdevice %s\n", s(CNF_GetRtcDevice()));
  printf("maxupdateskew %.17g\n", CNF_GetMaxUpdateSkew());
  printf("maxdrift %.17g\n", CNF_GetMaxDrift());
  printf("maxclockerror %.17g\n", CNF_GetMaxClockError());
  printf("corrtimeratio %.17g\n", CNF_GetCorrectionTimeRatio());
  printf("authselectmode %d\n", (int)CNF_GetAuthSelectMode());
  printf("maxslewrate %.17g\n", CNF_GetMaxSlewRate());
  printf("clockprecision %.17g\n", CNF_GetClockPrecision());
  printf("maxdistance %.17g\n", CNF_GetMaxDistance());
  printf("maxjitter %.17g\n", CNF_GetMaxJitter());
  printf("maxstratum %d\n", CNF_GetMaxStratum());
  printf("minstratum %d\n", CNF_GetMinStratum());
  printf("reselectdist %.17g\n", CNF_GetReselectDistance());
  printf("stratumweight %.17g\n", CNF_GetStratumWeight());
  printf("combinelimit %.17g\n", CNF_GetCombineLimit());
  printf("manual %d\n", CNF_GetManualEnabled());
  arr = CNF_GetOpenCommands();
  printf("opencommands");
  for (i = 0; i < ARR_GetSize(arr); i++)
    printf(" %d", *(int *)ARR_GetElement(arr, i));
  printf("\n");
  printf("cmdport %d\n", CNF_GetCommandPort());
  if (CNF_AllowLocalReference(&a, &b, &x, &y, &z, &w))
    printf("local stratum=%d orphan=%d distance=%.17g activate=%.17g waitsynced=%.17g"
           " waitunsynced=%.17g\n", a, b, x, y, z, w);
  else
    printf("local off\n");
  printf("rtconutc %d\n", CNF_GetRtcOnUtc());
  printf("rtcsync %d\n", CNF_GetRtcSync());
  CNF_GetMakeStep(&a, &x);
  printf("makestep %.17g %d\n", x, a);
  CNF_GetMaxChange(&a, &b, &x);
  printf("maxchange %.17g %d %d\n", x, a, b);
  printf("logchange %.17g\n", CNF_GetLogChange());
  CNF_GetMailOnChange(&a, &x, &p);
  printf("mailonchange %d %.17g %s\n", a, x, s(p));
  printf("noclientlog %d\n", CNF_GetNoClientLog());
  printf("clientloglimit %lu\n", CNF_GetClientLogLimit());
  CNF_GetFallbackDrifts(&a, &b);
  printf("fallbackdrift %d %d\n", a, b);
  for (i = 0; i <= 3; i++) {
    CNF_GetBindAddress(i, &ip);
    printf("bindaddress %d %d %s\n", i, ip.family, ip.family <= 3 ? UTI_IPToString(&ip) : "?");
    CNF_GetBindAcquisitionAddress(i, &ip);
    printf("bindacqaddress %d %d %s\n", i, ip.family, ip.family <= 3 ? UTI_IPToString(&ip) : "?");
    CNF_GetBindCommandAddress(i, &ip);
    printf("bindcmdaddress %d %d %s\n", i, ip.family, ip.family <= 3 ? UTI_IPToString(&ip) : "?");
  }
  printf("binddevice %s\n", s(CNF_GetBindNtpInterface()));
  printf("bindacqdevice %s\n", s(CNF_GetBindAcquisitionInterface()));
  printf("bindcmddevice %s\n", s(CNF_GetBindCommandInterface()));
  printf("bindcmdpath %s\n", s(CNF_GetBindCommandPath()));
  printf("dscp %d\n", CNF_GetNtpDscp());
  printf("ntpsigndsocket %s\n", s(CNF_GetNtpSigndSocket()));
  printf("pidfile %s\n", s(CNF_GetPidFile()));
  printf("leapsecmode %d\n", (int)CNF_GetLeapSecMode());
  printf("leapsectz %s\n", s(CNF_GetLeapSecTimezone()));
  printf("leapseclist %s\n", s(CNF_GetLeapSecList()));
  printf("sched_priority %d\n", CNF_GetSchedPriority());
  printf("lock_all %d\n", CNF_GetLockMemory());
  a = CNF_GetNTPRateLimit(&b, &c, &d, &i);
  printf("ratelimit %d %d %d %d %d\n", a, b, c, d, i);
  a = CNF_GetNtsRateLimit(&b, &c, &d);
  printf("ntsratelimit %d %d %d %d\n", a, b, c, d);
  a = CNF_GetCommandRateLimit(&b, &c, &d);
  printf("cmdratelimit %d %d %d %d\n", a, b, c, d);
  CNF_GetSmooth(&x, &y, &a);
  printf("smoothtime %.17g %.17g %d\n", x, y, a);
  CNF_GetTempComp(&p, &x, &q, &y, &z, &w, &v);
  printf("tempcomp %s %.17g %s %.17g %.17g %.17g %.17g\n", s(p), x, s(q), y, z, w, v);
  printf("user %s\n", s(CNF_GetUser()));
  printf("maxsamples %d\n", CNF_GetMaxSamples());
  printf("minsamples %d\n", CNF_GetMinSamples());
  printf("minsources %d\n", CNF_GetMinSources());
  printf("hwclockfile %s\n", s(CNF_GetHwclockFile()));
  printf("initsources %d\n", CNF_GetInitSources());
  printf("initstepthreshold %.17g\n", CNF_GetInitStepThreshold());
  for (i = 0; CNF_GetHwTsInterface(i, &iface); i++)
    printf("hwtimestamp %s minpoll=%d maxpoll=%d minsamples=%d maxsamples=%d nocrossts=%d"
           " rxfilter=%d precision=%.17g txcomp=%.17g rxcomp=%.17g\n", iface->name,
           iface->minpoll, iface->maxpoll, iface->min_samples, iface->max_samples,
           iface->nocrossts, (int)iface->rxfilter, iface->precision, iface->tx_comp,
           iface->rx_comp);
  printf("hwtstimeout %.17g\n", CNF_GetHwTsTimeout());
  printf("maxtxbuffers %d\n", CNF_GetMaxTxBuffers());
  printf("ptpport %d\n", CNF_GetPtpPort());
  printf("ptpdomain %d\n", CNF_GetPtpDomain());
  printf("refresh %d\n", CNF_GetRefresh());
  arr = CNF_GetNtsAeads();
  printf("ntsaeads");
  for (i = 0; i < ARR_GetSize(arr); i++)
    printf(" %d", *(int *)ARR_GetElement(arr, i));
  printf("\n");
  printf("ntsdumpdir %s\n", s(CNF_GetNtsDumpDir()));
  printf("ntsntpserver %s\n", s(CNF_GetNtsNtpServer()));
  printf("ntsport %d\n", CNF_GetNtsServerPort());
  printf("ntsprocesses %d\n", CNF_GetNtsServerProcesses());
  printf("maxntsconnections %d\n", CNF_GetNtsServerConnections());
  printf("ntsrefresh %d\n", CNF_GetNtsRefresh());
  printf("ntsrotate %d\n", CNF_GetNtsRotate());
  a = CNF_GetNtsTrustedCertsPaths(&paths, &ids);
  for (i = 0; i < a; i++)
    printf("ntstrustedcerts %u %s\n", ids[i], paths[i]);
  printf("nosystemcert %d\n", CNF_GetNoSystemCert());
  printf("nocerttimecheck %d\n", CNF_GetNoCertTimeCheck());
  fflush(stdout);
}

static int
probe_conf(int argc, char **argv)
{
  int i, restarted = 0, client_only = 0, print = 0, dirs = 0, access = 0;
  unsigned int uid = 0, gid = 0;
  const char *file = NULL, *reload;
  const char **certs, **keys;
  char buf[4096];

  for (i = 0; i < argc; i++) {
    if (!strcmp(argv[i], "-R"))
      restarted = 1;
    else if (!strcmp(argv[i], "-c"))
      client_only = 1;
    else if (!strcmp(argv[i], "-p"))
      print = 1;
    else if (!strcmp(argv[i], "-a"))
      access = 1;
    else if (!strcmp(argv[i], "-d") && i + 1 < argc && sscanf(argv[i + 1], "%u:%u", &uid, &gid) == 2)
      dirs = 1, i++;
    else if (!strcmp(argv[i], "-f") && i + 1 < argc)
      file = argv[++i];
    else
      break;
  }

  CNF_Initialise(restarted, client_only);
  if (print)
    CNF_EnablePrint();
  if (file) {
    CNF_ReadFile(file);
  } else {
    for (; i < argc; i++) {
      snprintf(buf, sizeof (buf), "%s", argv[i]);
      CNF_ParseLine(NULL, i + 1, buf);
    }
  }
  fflush(stdout);

  dump_conf();

  if (dirs)
    CNF_CreateDirs(uid, gid);
  if (access)
    CNF_CheckReadOnlyAccess();

  CNF_AddInitSources();
  CNF_AddSources();
  CNF_AddRefclocks();
  CNF_AddBroadcasts();
  CNF_SetupAccessRestrictions();
  fflush(stdout);

  if ((reload = getenv("PROBE_RELOAD"))) {
    if (system(reload))
      ;
    printf("reload\n");
    CNF_ReloadSources();
    fflush(stdout);
  }
  if ((reload = getenv("PROBE_RELOAD2"))) {
    if (system(reload))
      ;
    printf("reload\n");
    CNF_ReloadSources();
    fflush(stdout);
  }

  i = CNF_GetNtsServerCertAndKeyFiles(&certs, &keys);
  for (; i > 0; i--)
    printf("ntsserver %s %s\n", certs[i - 1], keys[i - 1]);

  CNF_Finalise();
  return 0;
}

/* ---- keys ---- */

static void
print_hex(const unsigned char *b, int len)
{
  int i;

  for (i = 0; i < len; i++)
    printf("%02x", b[i]);
}

static int
probe_keys(int argc, char **argv)
{
  static const unsigned char data[] = "chrony-rs probe data: the quick brown fox";
  unsigned char auth[64];
  char buf[4096];
  int i, type, bits, len, trunc;
  uint32_t id;

  CNF_Initialise(0, 0);
  snprintf(buf, sizeof (buf), "keyfile %s", argv[0]);
  CNF_ParseLine(NULL, 1, buf);
  KEY_Initialise();

  for (i = 1; i < argc; i++) {
    if (sscanf(argv[i], "%u", &id) != 1)
      continue;
    printf("id %u known=%d", id, KEY_KeyKnown(id));
    if (KEY_GetKeyInfo(id, &type, &bits))
      printf(" type=%d bits=%d", type, bits);
    printf(" authlen=%d secure=%d", KEY_GetAuthLength(id), KEY_CheckKeyLength(id));
    for (len = 0; len <= 64; len += 4) {
      memset(auth, 0, sizeof (auth));
      printf(" gen%d=%d:", len, KEY_GenerateAuth(id, data, sizeof (data) - 1, auth, len));
      print_hex(auth, len);
    }
    len = KEY_GenerateAuth(id, data, sizeof (data) - 1, auth, sizeof (auth));
    for (trunc = 0; trunc <= 64; trunc += 4)
      printf(" check%d=%d,%d,%d", trunc,
             KEY_CheckAuth(id, data, sizeof (data) - 1, auth, len, trunc),
             KEY_CheckAuth(id, data, sizeof (data) - 1, auth, trunc < len ? trunc : len, trunc),
             KEY_CheckAuth(id, data, sizeof (data) - 2, auth, len, trunc));
    printf("\n");
  }

  KEY_Finalise();
  CNF_Finalise();
  return 0;
}

/* ---- util and cmdparse ---- */

static long long
ll(const char *w)
{
  return strtoll(w, NULL, 0);
}

static double
dbl(const char *w)
{
  double d = 0.0;

  if (sscanf(w, "%lf", &d) != 1)
    d = 0.0;
  return d;
}

static void
run_util(char *fn, char **w, int n, char *rest)
{
  struct timespec ts, ts2, ts3;
  struct timeval tv;
  NTP_int64 n64, n64b;
  IPAddr ip;
  IPSockAddr sa;
  CPS_NTP_Source src;
  CPS_Status st;
  double d, e, f, g;
  uint32_t u;
  int a, b, i;
  const char *type;
  char *key, *words[4], buf[2100];
  unsigned char bytes[64];

#define W(i) ((i) < n ? w[i] : "0")

  if (!strcmp(fn, "d2ts")) {
    UTI_DoubleToTimespec(dbl(W(0)), &ts);
    printf("%lld %ld\n", (long long)ts.tv_sec, ts.tv_nsec);
  } else if (!strcmp(fn, "ts2d")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1));
    printf("%.17g\n", UTI_TimespecToDouble(&ts));
  } else if (!strcmp(fn, "d2tv")) {
    UTI_DoubleToTimeval(dbl(W(0)), &tv);
    printf("%lld %ld\n", (long long)tv.tv_sec, (long)tv.tv_usec);
  } else if (!strcmp(fn, "tv2d")) {
    tv.tv_sec = ll(W(0)); tv.tv_usec = ll(W(1));
    printf("%.17g\n", UTI_TimevalToDouble(&tv));
  } else if (!strcmp(fn, "normts")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1));
    UTI_NormaliseTimespec(&ts);
    printf("%lld %ld\n", (long long)ts.tv_sec, ts.tv_nsec);
  } else if (!strcmp(fn, "diffts")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1)); ts2.tv_sec = ll(W(2)); ts2.tv_nsec = ll(W(3));
    UTI_DiffTimespecs(&ts3, &ts, &ts2);
    printf("%lld %ld %.17g %d\n", (long long)ts3.tv_sec, ts3.tv_nsec,
           UTI_DiffTimespecsToDouble(&ts, &ts2), UTI_CompareTimespecs(&ts, &ts2));
  } else if (!strcmp(fn, "addd")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1));
    UTI_AddDoubleToTimespec(&ts, dbl(W(2)), &ts2);
    printf("%lld %ld %s\n", (long long)ts2.tv_sec, ts2.tv_nsec, UTI_TimespecToString(&ts2));
  } else if (!strcmp(fn, "avg")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1)); ts2.tv_sec = ll(W(2)); ts2.tv_nsec = ll(W(3));
    UTI_AverageDiffTimespecs(&ts, &ts2, &ts3, &d);
    printf("%lld %ld %.17g\n", (long long)ts3.tv_sec, ts3.tv_nsec, d);
  } else if (!strcmp(fn, "adjust")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1)); ts2.tv_sec = ll(W(2)); ts2.tv_nsec = ll(W(3));
    UTI_AdjustTimespec(&ts, &ts2, &ts3, &d, dbl(W(4)), dbl(W(5)));
    printf("%lld %ld %.17g\n", (long long)ts3.tv_sec, ts3.tv_nsec, d);
  } else if (!strcmp(fn, "ntp32")) {
    d = dbl(W(0));
    printf("%08x %08x %.17g %.17g\n", ntohl(UTI_DoubleToNtp32(d)), ntohl(UTI_DoubleToNtp32f28(d)),
           UTI_Ntp32ToDouble(UTI_DoubleToNtp32(d)), UTI_Ntp32f28ToDouble(UTI_DoubleToNtp32f28(d)));
  } else if (!strcmp(fn, "ntp32d")) {
    u = htonl((uint32_t)ll(W(0)));
    printf("%.17g %.17g\n", UTI_Ntp32ToDouble(u), UTI_Ntp32f28ToDouble(u));
  } else if (!strcmp(fn, "ts2ntp")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1));
    n64b.hi = htonl((uint32_t)ll(W(2))); n64b.lo = htonl((uint32_t)ll(W(3)));
    UTI_TimespecToNtp64(&ts, &n64, n > 2 ? &n64b : NULL);
    UTI_Ntp64ToTimespec(&n64, &ts2);
    printf("%08x %08x %lld %ld %s %.17g\n", ntohl(n64.hi), ntohl(n64.lo), (long long)ts2.tv_sec,
           ts2.tv_nsec, UTI_Ntp64ToString(&n64), UTI_Ntp64ToDouble(&n64));
  } else if (!strcmp(fn, "ntp2ts")) {
    n64.hi = htonl((uint32_t)ll(W(0))); n64.lo = htonl((uint32_t)ll(W(1)));
    n64b.hi = htonl((uint32_t)ll(W(2))); n64b.lo = htonl((uint32_t)ll(W(3)));
    UTI_Ntp64ToTimespec(&n64, &ts);
    printf("%lld %ld %.17g %d %d %d\n", (long long)ts.tv_sec, ts.tv_nsec,
           UTI_DiffNtp64ToDouble(&n64, &n64b), UTI_CompareNtp64(&n64, &n64b),
           UTI_IsZeroNtp64(&n64), UTI_IsEqualAnyNtp64(&n64, NULL, &n64b, NULL));
  } else if (!strcmp(fn, "d2ntp")) {
    UTI_DoubleToNtp64(dbl(W(0)), &n64);
    printf("%08x %08x\n", ntohl(n64.hi), ntohl(n64.lo));
  } else if (!strcmp(fn, "sane")) {
    ts.tv_sec = ll(W(0)); ts.tv_nsec = ll(W(1));
    printf("%d\n", UTI_IsTimeOffsetSane(&ts, dbl(W(2))));
  } else if (!strcmp(fn, "log2")) {
    printf("%.17g\n", UTI_Log2ToDouble((int)ll(W(0))));
  } else if (!strcmp(fn, "float")) {
    d = dbl(W(0));
    u = UTI_FloatHostToNetwork(d).f;
    printf("%08x %.17g\n", ntohl(u), UTI_FloatNetworkToHost((Float){u}));
  } else if (!strcmp(fn, "floatd")) {
    u = htonl((uint32_t)ll(W(0)));
    printf("%.17g\n", UTI_FloatNetworkToHost((Float){u}));
  } else if (!strcmp(fn, "ip")) {
    if (UTI_StringToIP(W(0), &ip)) {
      printf("%d %s refid=%08x\n", ip.family, UTI_IPToString(&ip), UTI_IPToRefid(&ip));
      sa.ip_addr = ip; sa.port = (uint16_t)ll(W(1));
      printf("%s %s %s\n", UTI_IPSockAddrToString(&sa), UTI_IPSubnetToString(&ip, (int)ll(W(2))),
             UTI_IPSubnetToString(&ip, ip.family == IPADDR_INET6 ? 128 : 32));
    } else if (UTI_StringToIdIP(W(0), &ip)) {
      printf("id %s\n", UTI_IPToString(&ip));
    } else {
      printf("not an address\n");
    }
  } else if (!strcmp(fn, "cmpip")) {
    IPAddr ip2, mask;
    a = UTI_StringToIP(W(0), &ip);
    b = UTI_StringToIP(W(1), &ip2);
    i = n > 2 && UTI_StringToIP(W(2), &mask);
    if (a && b)
      printf("%d\n", UTI_CompareIPs(&ip, &ip2, i ? &mask : NULL));
    else
      printf("-\n");
  } else if (!strcmp(fn, "refid")) {
    printf("[%s]\n", UTI_RefidToString((uint32_t)ll(W(0))));
  } else if (!strcmp(fn, "timelog")) {
    printf("%s\n", UTI_TimeToLogForm((time_t)ll(W(0))));
  } else if (!strcmp(fn, "hex2b")) {
    a = (int)ll(W(1));
    if (a > (int)sizeof (bytes))
      a = sizeof (bytes);
    i = UTI_HexToBytes(W(0), bytes, a);
    printf("%d ", i);
    for (b = 0; b < i; b++)
      printf("%02x", bytes[b]);
    printf("\n");
  } else if (!strcmp(fn, "b2h")) {
    a = UTI_HexToBytes(W(0), bytes, sizeof (bytes));
    i = UTI_BytesToHex(bytes, a, buf, (unsigned int)ll(W(1)) < sizeof (buf) ? (unsigned int)ll(W(1)) : sizeof (buf));
    printf("%d %s\n", i, i ? buf : "");
  } else if (!strcmp(fn, "pathdir")) {
    key = UTI_PathToDir(rest);
    printf("[%s]\n", key);
    Free(key);
  } else if (!strcmp(fn, "split")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    a = UTI_SplitString(buf, words, 4);
    printf("%d", a);
    for (i = 0; i < 4 && i < a; i++)
      printf(" [%s]", words[i]);
    printf("\n");
  } else if (!strcmp(fn, "normalize")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    CPS_NormalizeLine(buf);
    printf("[%s]\n", buf);
  } else if (!strcmp(fn, "splitword")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    key = CPS_SplitWord(buf);
    printf("[%s] [%s]\n", buf, key);
  } else if (!strcmp(fn, "ntpsrc")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    memset(&src, 0, sizeof (src));
    st = CPS_ParseNTPSourceAdd(buf, &src);
    printf("%d name=%s family=%d port=%d\n", (int)st, st == CPS_MissingArgument ? "-" : src.name,
           src.family, src.port);
    print_params(&src.params);
  } else if (!strcmp(fn, "allow")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    memset(&ip, 0, sizeof (ip));
    a = b = -7;
    i = CPS_ParseAllowDeny(buf, &a, &ip, &b);
    if (i)
      printf("1 all=%d %d %s bits=%d\n", a, ip.family, UTI_IPToString(&ip), b);
    else
      printf("0\n");
  } else if (!strcmp(fn, "local")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    st = CPS_ParseLocal(buf, &a, &b, &d, &e, &f, &g);
    printf("%d", (int)st);
    if (st == CPS_Success)
      printf(" %d %d %.17g %.17g %.17g %.17g", a, b, d, e, f, g);
    printf("\n");
  } else if (!strcmp(fn, "key")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    if (CPS_ParseKey(buf, &u, &type, &key))
      printf("1 %u [%s] [%s]\n", u, type, key);
    else
      printf("0\n");
  } else if (!strcmp(fn, "prefid")) {
    snprintf(buf, sizeof (buf), "%s", rest);
    u = 0x55555555;
    a = CPS_ParseRefid(buf, &u);
    printf("%d %08x\n", a, a ? u : 0);
  } else if (!strcmp(fn, "dns")) {
    IPAddr ips[DNS_MAX_ADDRESSES];
    a = (int)ll(W(1));
    DNS_SetAddressFamily((int)ll(W(2)));
    i = DNS_Name2IPAddress(W(0), ips, a);
    printf("%d", i);
    for (b = 0; b < a && b < DNS_MAX_ADDRESSES; b++)
      printf(" %s", UTI_IPToString(&ips[b]));
    printf("\n");
    DNS_SetAddressFamily(IPADDR_UNSPEC);
  } else {
    printf("unknown %s\n", fn);
  }
  fflush(stdout);
}

static int
probe_util(void)
{
  char line[2100], *w[16], *fn, *rest, copy[2100];
  int n;

  while (fgets(line, sizeof (line), stdin)) {
    line[strcspn(line, "\n")] = '\0';
    rest = strchr(line, ' ');
    rest = rest ? rest + 1 : line + strlen(line);
    snprintf(copy, sizeof (copy), "%s", line);
    fn = strtok(copy, " ");
    if (!fn)
      continue;
    for (n = 0; n < 16 && (w[n] = strtok(NULL, " ")); n++)
      ;
    printf("%s: ", line);
    run_util(fn, w, n, rest);
  }
  return 0;
}

int
main(int argc, char **argv)
{
  LOG_Initialise();

  if (argc >= 2 && !strcmp(argv[1], "conf"))
    return probe_conf(argc - 2, argv + 2);
  if (argc >= 3 && !strcmp(argv[1], "keys"))
    return probe_keys(argc - 2, argv + 2);
  if (argc >= 2 && !strcmp(argv[1], "util"))
    return probe_util();

  fprintf(stderr, "usage: probe conf|keys|util ...\n");
  return 2;
}
