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
 *   probe getdate NOW < LINES
 *       get_date() of each line, relative to the time NOW.
 *   probe layout
 *       the size and offsets of candm.h's structs, and the lengths of pktlength.c.
 *   probe util < COMMANDS
 *       one function call per input line (see run_util()).
 *   probe regress SEED COUNT
 *       COUNT rounds of regress.c's functions and a quantiles.c instance on data
 *       made by a xorshift generator seeded with SEED.
 *
 *   probe stats SEED COUNT
 *       COUNT steps of a sourcestats.c instance and a samplefilt.c filter fed with
 *       generated samples, with every function's results; LCL_ functions are stubs.
 *
 * Doubles are printed with %.17g, so equal output means equal bits.
 *
 * 20261207 - Added the regress probe (regress.c, quantiles.c) - Claude - scottfk
 * 20261207 - Added the adf util command (addrfilt.c) - Claude - scottfk
 * 20261207 - Added the stats probe (sourcestats.c, samplefilt.c) - Claude - scottfk
 */

#include "config.h"
#include "sysincl.h"

#include "addressing.h"
#include "addrfilt.h"
#include "array.h"
#include "candm.h"
#include "cmdparse.h"
#include "conf.h"
#include "getdate.h"
#include "keys.h"
#include "logging.h"
#include "memory.h"
#include "nameserv.h"
#include "ntp_sources.h"
#include "pktlength.h"
#include "quantiles.h"
#include "refclock.h"
#include "regress.h"
#include "samplefilt.h"
#include "sourcestats.h"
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
  } else if (!strcmp(fn, "adf")) {
    /* A table kept between the lines: adf allow|allowall|deny|denyall ADDR BITS,
       adf check ADDR, adf any FAMILY, adf reset; ADDR "any" is unspecified */
    static ADF_AuthTable table = NULL;
    ADF_Status r = ADF_SUCCESS;

    if (!table)
      table = ADF_CreateTable();
    if (!strcmp(W(1), "any"))
      ip.family = IPADDR_UNSPEC;
    else if (!UTI_StringToIP(W(1), &ip))
      ip.family = 99;
    if (!strcmp(W(0), "allow"))
      r = ADF_Allow(table, &ip, (int)ll(W(2)));
    else if (!strcmp(W(0), "allowall"))
      r = ADF_AllowAll(table, &ip, (int)ll(W(2)));
    else if (!strcmp(W(0), "deny"))
      r = ADF_Deny(table, &ip, (int)ll(W(2)));
    else if (!strcmp(W(0), "denyall"))
      r = ADF_DenyAll(table, &ip, (int)ll(W(2)));
    if (!strcmp(W(0), "check"))
      printf("%d\n", ADF_IsAllowed(table, &ip));
    else if (!strcmp(W(0), "any"))
      printf("%d\n", ADF_IsAnyAllowed(table, (int)ll(W(1))));
    else if (!strcmp(W(0), "reset")) {
      ADF_DestroyTable(table);
      table = ADF_CreateTable();
      printf("reset\n");
    } else
      printf("%s\n", r == ADF_SUCCESS ? "ok" : "bad");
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

/* ---- candm.h and pktlength.c ---- */

static int
probe_layout(void)
{
  CMD_Request req;
  CMD_Reply rpy;
  int i, v;

  printf("IPAddr size %zu align %zu\n", sizeof (IPAddr), __alignof__ (IPAddr));
  printf("REQ_Null size %zu\n", sizeof (REQ_Null));
  printf("REQ_Null.EOR %zu\n", offsetof(REQ_Null, EOR));
  printf("REQ_Online size %zu\n", sizeof (REQ_Online));
  printf("REQ_Online.mask %zu\n", offsetof(REQ_Online, mask));
  printf("REQ_Online.address %zu\n", offsetof(REQ_Online, address));
  printf("REQ_Online.EOR %zu\n", offsetof(REQ_Online, EOR));
  printf("REQ_Offline size %zu\n", sizeof (REQ_Offline));
  printf("REQ_Offline.mask %zu\n", offsetof(REQ_Offline, mask));
  printf("REQ_Offline.address %zu\n", offsetof(REQ_Offline, address));
  printf("REQ_Offline.EOR %zu\n", offsetof(REQ_Offline, EOR));
  printf("REQ_Burst size %zu\n", sizeof (REQ_Burst));
  printf("REQ_Burst.mask %zu\n", offsetof(REQ_Burst, mask));
  printf("REQ_Burst.address %zu\n", offsetof(REQ_Burst, address));
  printf("REQ_Burst.n_good_samples %zu\n", offsetof(REQ_Burst, n_good_samples));
  printf("REQ_Burst.n_total_samples %zu\n", offsetof(REQ_Burst, n_total_samples));
  printf("REQ_Burst.EOR %zu\n", offsetof(REQ_Burst, EOR));
  printf("REQ_Modify_Minpoll size %zu\n", sizeof (REQ_Modify_Minpoll));
  printf("REQ_Modify_Minpoll.address %zu\n", offsetof(REQ_Modify_Minpoll, address));
  printf("REQ_Modify_Minpoll.new_minpoll %zu\n", offsetof(REQ_Modify_Minpoll, new_minpoll));
  printf("REQ_Modify_Minpoll.EOR %zu\n", offsetof(REQ_Modify_Minpoll, EOR));
  printf("REQ_Modify_Maxpoll size %zu\n", sizeof (REQ_Modify_Maxpoll));
  printf("REQ_Modify_Maxpoll.address %zu\n", offsetof(REQ_Modify_Maxpoll, address));
  printf("REQ_Modify_Maxpoll.new_maxpoll %zu\n", offsetof(REQ_Modify_Maxpoll, new_maxpoll));
  printf("REQ_Modify_Maxpoll.EOR %zu\n", offsetof(REQ_Modify_Maxpoll, EOR));
  printf("REQ_Dump size %zu\n", sizeof (REQ_Dump));
  printf("REQ_Dump.pad %zu\n", offsetof(REQ_Dump, pad));
  printf("REQ_Dump.EOR %zu\n", offsetof(REQ_Dump, EOR));
  printf("REQ_Modify_Maxdelay size %zu\n", sizeof (REQ_Modify_Maxdelay));
  printf("REQ_Modify_Maxdelay.address %zu\n", offsetof(REQ_Modify_Maxdelay, address));
  printf("REQ_Modify_Maxdelay.new_max_delay %zu\n", offsetof(REQ_Modify_Maxdelay, new_max_delay));
  printf("REQ_Modify_Maxdelay.EOR %zu\n", offsetof(REQ_Modify_Maxdelay, EOR));
  printf("REQ_Modify_Maxdelayratio size %zu\n", sizeof (REQ_Modify_Maxdelayratio));
  printf("REQ_Modify_Maxdelayratio.address %zu\n", offsetof(REQ_Modify_Maxdelayratio, address));
  printf("REQ_Modify_Maxdelayratio.new_max_delay_ratio %zu\n", offsetof(REQ_Modify_Maxdelayratio, new_max_delay_ratio));
  printf("REQ_Modify_Maxdelayratio.EOR %zu\n", offsetof(REQ_Modify_Maxdelayratio, EOR));
  printf("REQ_Modify_Maxdelaydevratio size %zu\n", sizeof (REQ_Modify_Maxdelaydevratio));
  printf("REQ_Modify_Maxdelaydevratio.address %zu\n", offsetof(REQ_Modify_Maxdelaydevratio, address));
  printf("REQ_Modify_Maxdelaydevratio.new_max_delay_dev_ratio %zu\n", offsetof(REQ_Modify_Maxdelaydevratio, new_max_delay_dev_ratio));
  printf("REQ_Modify_Maxdelaydevratio.EOR %zu\n", offsetof(REQ_Modify_Maxdelaydevratio, EOR));
  printf("REQ_Modify_Minstratum size %zu\n", sizeof (REQ_Modify_Minstratum));
  printf("REQ_Modify_Minstratum.address %zu\n", offsetof(REQ_Modify_Minstratum, address));
  printf("REQ_Modify_Minstratum.new_min_stratum %zu\n", offsetof(REQ_Modify_Minstratum, new_min_stratum));
  printf("REQ_Modify_Minstratum.EOR %zu\n", offsetof(REQ_Modify_Minstratum, EOR));
  printf("REQ_Modify_Polltarget size %zu\n", sizeof (REQ_Modify_Polltarget));
  printf("REQ_Modify_Polltarget.address %zu\n", offsetof(REQ_Modify_Polltarget, address));
  printf("REQ_Modify_Polltarget.new_poll_target %zu\n", offsetof(REQ_Modify_Polltarget, new_poll_target));
  printf("REQ_Modify_Polltarget.EOR %zu\n", offsetof(REQ_Modify_Polltarget, EOR));
  printf("REQ_Modify_Maxupdateskew size %zu\n", sizeof (REQ_Modify_Maxupdateskew));
  printf("REQ_Modify_Maxupdateskew.new_max_update_skew %zu\n", offsetof(REQ_Modify_Maxupdateskew, new_max_update_skew));
  printf("REQ_Modify_Maxupdateskew.EOR %zu\n", offsetof(REQ_Modify_Maxupdateskew, EOR));
  printf("REQ_Modify_Makestep size %zu\n", sizeof (REQ_Modify_Makestep));
  printf("REQ_Modify_Makestep.limit %zu\n", offsetof(REQ_Modify_Makestep, limit));
  printf("REQ_Modify_Makestep.threshold %zu\n", offsetof(REQ_Modify_Makestep, threshold));
  printf("REQ_Modify_Makestep.EOR %zu\n", offsetof(REQ_Modify_Makestep, EOR));
  printf("REQ_Settime size %zu\n", sizeof (REQ_Settime));
  printf("REQ_Settime.ts %zu\n", offsetof(REQ_Settime, ts));
  printf("REQ_Settime.EOR %zu\n", offsetof(REQ_Settime, EOR));
  printf("REQ_Local size %zu\n", sizeof (REQ_Local));
  printf("REQ_Local.on_off %zu\n", offsetof(REQ_Local, on_off));
  printf("REQ_Local.stratum %zu\n", offsetof(REQ_Local, stratum));
  printf("REQ_Local.distance %zu\n", offsetof(REQ_Local, distance));
  printf("REQ_Local.orphan %zu\n", offsetof(REQ_Local, orphan));
  printf("REQ_Local.activate %zu\n", offsetof(REQ_Local, activate));
  printf("REQ_Local.wait_synced %zu\n", offsetof(REQ_Local, wait_synced));
  printf("REQ_Local.wait_unsynced %zu\n", offsetof(REQ_Local, wait_unsynced));
  printf("REQ_Local.EOR %zu\n", offsetof(REQ_Local, EOR));
  printf("REQ_Manual size %zu\n", sizeof (REQ_Manual));
  printf("REQ_Manual.option %zu\n", offsetof(REQ_Manual, option));
  printf("REQ_Manual.EOR %zu\n", offsetof(REQ_Manual, EOR));
  printf("REQ_Source_Data size %zu\n", sizeof (REQ_Source_Data));
  printf("REQ_Source_Data.index %zu\n", offsetof(REQ_Source_Data, index));
  printf("REQ_Source_Data.EOR %zu\n", offsetof(REQ_Source_Data, EOR));
  printf("REQ_Allow_Deny size %zu\n", sizeof (REQ_Allow_Deny));
  printf("REQ_Allow_Deny.ip %zu\n", offsetof(REQ_Allow_Deny, ip));
  printf("REQ_Allow_Deny.subnet_bits %zu\n", offsetof(REQ_Allow_Deny, subnet_bits));
  printf("REQ_Allow_Deny.EOR %zu\n", offsetof(REQ_Allow_Deny, EOR));
  printf("REQ_Ac_Check size %zu\n", sizeof (REQ_Ac_Check));
  printf("REQ_Ac_Check.ip %zu\n", offsetof(REQ_Ac_Check, ip));
  printf("REQ_Ac_Check.EOR %zu\n", offsetof(REQ_Ac_Check, EOR));
  printf("REQ_NTP_Source size %zu\n", sizeof (REQ_NTP_Source));
  printf("REQ_NTP_Source.type %zu\n", offsetof(REQ_NTP_Source, type));
  printf("REQ_NTP_Source.name %zu\n", offsetof(REQ_NTP_Source, name));
  printf("REQ_NTP_Source.port %zu\n", offsetof(REQ_NTP_Source, port));
  printf("REQ_NTP_Source.minpoll %zu\n", offsetof(REQ_NTP_Source, minpoll));
  printf("REQ_NTP_Source.maxpoll %zu\n", offsetof(REQ_NTP_Source, maxpoll));
  printf("REQ_NTP_Source.presend_minpoll %zu\n", offsetof(REQ_NTP_Source, presend_minpoll));
  printf("REQ_NTP_Source.min_stratum %zu\n", offsetof(REQ_NTP_Source, min_stratum));
  printf("REQ_NTP_Source.poll_target %zu\n", offsetof(REQ_NTP_Source, poll_target));
  printf("REQ_NTP_Source.version %zu\n", offsetof(REQ_NTP_Source, version));
  printf("REQ_NTP_Source.max_sources %zu\n", offsetof(REQ_NTP_Source, max_sources));
  printf("REQ_NTP_Source.min_samples %zu\n", offsetof(REQ_NTP_Source, min_samples));
  printf("REQ_NTP_Source.max_samples %zu\n", offsetof(REQ_NTP_Source, max_samples));
  printf("REQ_NTP_Source.max_unreach %zu\n", offsetof(REQ_NTP_Source, max_unreach));
  printf("REQ_NTP_Source.filter_length %zu\n", offsetof(REQ_NTP_Source, filter_length));
  printf("REQ_NTP_Source.authkey %zu\n", offsetof(REQ_NTP_Source, authkey));
  printf("REQ_NTP_Source.nts_port %zu\n", offsetof(REQ_NTP_Source, nts_port));
  printf("REQ_NTP_Source.cert_set %zu\n", offsetof(REQ_NTP_Source, cert_set));
  printf("REQ_NTP_Source.max_nts_retry %zu\n", offsetof(REQ_NTP_Source, max_nts_retry));
  printf("REQ_NTP_Source.max_delay %zu\n", offsetof(REQ_NTP_Source, max_delay));
  printf("REQ_NTP_Source.max_delay_ratio %zu\n", offsetof(REQ_NTP_Source, max_delay_ratio));
  printf("REQ_NTP_Source.max_delay_dev_ratio %zu\n", offsetof(REQ_NTP_Source, max_delay_dev_ratio));
  printf("REQ_NTP_Source.max_delay_quant %zu\n", offsetof(REQ_NTP_Source, max_delay_quant));
  printf("REQ_NTP_Source.min_delay %zu\n", offsetof(REQ_NTP_Source, min_delay));
  printf("REQ_NTP_Source.asymmetry %zu\n", offsetof(REQ_NTP_Source, asymmetry));
  printf("REQ_NTP_Source.offset %zu\n", offsetof(REQ_NTP_Source, offset));
  printf("REQ_NTP_Source.flags %zu\n", offsetof(REQ_NTP_Source, flags));
  printf("REQ_NTP_Source.reserved %zu\n", offsetof(REQ_NTP_Source, reserved));
  printf("REQ_NTP_Source.EOR %zu\n", offsetof(REQ_NTP_Source, EOR));
  printf("REQ_Del_Source size %zu\n", sizeof (REQ_Del_Source));
  printf("REQ_Del_Source.ip_addr %zu\n", offsetof(REQ_Del_Source, ip_addr));
  printf("REQ_Del_Source.EOR %zu\n", offsetof(REQ_Del_Source, EOR));
  printf("REQ_Dfreq size %zu\n", sizeof (REQ_Dfreq));
  printf("REQ_Dfreq.dfreq %zu\n", offsetof(REQ_Dfreq, dfreq));
  printf("REQ_Dfreq.EOR %zu\n", offsetof(REQ_Dfreq, EOR));
  printf("REQ_Doffset size %zu\n", sizeof (REQ_Doffset));
  printf("REQ_Doffset.doffset %zu\n", offsetof(REQ_Doffset, doffset));
  printf("REQ_Doffset.EOR %zu\n", offsetof(REQ_Doffset, EOR));
  printf("REQ_Sourcestats size %zu\n", sizeof (REQ_Sourcestats));
  printf("REQ_Sourcestats.index %zu\n", offsetof(REQ_Sourcestats, index));
  printf("REQ_Sourcestats.EOR %zu\n", offsetof(REQ_Sourcestats, EOR));
  printf("REQ_ClientAccessesByIndex size %zu\n", sizeof (REQ_ClientAccessesByIndex));
  printf("REQ_ClientAccessesByIndex.first_index %zu\n", offsetof(REQ_ClientAccessesByIndex, first_index));
  printf("REQ_ClientAccessesByIndex.n_clients %zu\n", offsetof(REQ_ClientAccessesByIndex, n_clients));
  printf("REQ_ClientAccessesByIndex.min_hits %zu\n", offsetof(REQ_ClientAccessesByIndex, min_hits));
  printf("REQ_ClientAccessesByIndex.reset %zu\n", offsetof(REQ_ClientAccessesByIndex, reset));
  printf("REQ_ClientAccessesByIndex.EOR %zu\n", offsetof(REQ_ClientAccessesByIndex, EOR));
  printf("REQ_ManualDelete size %zu\n", sizeof (REQ_ManualDelete));
  printf("REQ_ManualDelete.index %zu\n", offsetof(REQ_ManualDelete, index));
  printf("REQ_ManualDelete.EOR %zu\n", offsetof(REQ_ManualDelete, EOR));
  printf("REQ_ReselectDistance size %zu\n", sizeof (REQ_ReselectDistance));
  printf("REQ_ReselectDistance.distance %zu\n", offsetof(REQ_ReselectDistance, distance));
  printf("REQ_ReselectDistance.EOR %zu\n", offsetof(REQ_ReselectDistance, EOR));
  printf("REQ_SmoothTime size %zu\n", sizeof (REQ_SmoothTime));
  printf("REQ_SmoothTime.option %zu\n", offsetof(REQ_SmoothTime, option));
  printf("REQ_SmoothTime.EOR %zu\n", offsetof(REQ_SmoothTime, EOR));
  printf("REQ_NTPData size %zu\n", sizeof (REQ_NTPData));
  printf("REQ_NTPData.ip_addr %zu\n", offsetof(REQ_NTPData, ip_addr));
  printf("REQ_NTPData.EOR %zu\n", offsetof(REQ_NTPData, EOR));
  printf("REQ_NTPSourceName size %zu\n", sizeof (REQ_NTPSourceName));
  printf("REQ_NTPSourceName.ip_addr %zu\n", offsetof(REQ_NTPSourceName, ip_addr));
  printf("REQ_NTPSourceName.EOR %zu\n", offsetof(REQ_NTPSourceName, EOR));
  printf("REQ_AuthData size %zu\n", sizeof (REQ_AuthData));
  printf("REQ_AuthData.ip_addr %zu\n", offsetof(REQ_AuthData, ip_addr));
  printf("REQ_AuthData.EOR %zu\n", offsetof(REQ_AuthData, EOR));
  printf("REQ_SelectData size %zu\n", sizeof (REQ_SelectData));
  printf("REQ_SelectData.index %zu\n", offsetof(REQ_SelectData, index));
  printf("REQ_SelectData.EOR %zu\n", offsetof(REQ_SelectData, EOR));
  printf("REQ_Modify_SelectOpts size %zu\n", sizeof (REQ_Modify_SelectOpts));
  printf("REQ_Modify_SelectOpts.address %zu\n", offsetof(REQ_Modify_SelectOpts, address));
  printf("REQ_Modify_SelectOpts.ref_id %zu\n", offsetof(REQ_Modify_SelectOpts, ref_id));
  printf("REQ_Modify_SelectOpts.mask %zu\n", offsetof(REQ_Modify_SelectOpts, mask));
  printf("REQ_Modify_SelectOpts.options %zu\n", offsetof(REQ_Modify_SelectOpts, options));
  printf("REQ_Modify_SelectOpts.EOR %zu\n", offsetof(REQ_Modify_SelectOpts, EOR));
  printf("REQ_Modify_Offset size %zu\n", sizeof (REQ_Modify_Offset));
  printf("REQ_Modify_Offset.address %zu\n", offsetof(REQ_Modify_Offset, address));
  printf("REQ_Modify_Offset.ref_id %zu\n", offsetof(REQ_Modify_Offset, ref_id));
  printf("REQ_Modify_Offset.new_offset %zu\n", offsetof(REQ_Modify_Offset, new_offset));
  printf("REQ_Modify_Offset.EOR %zu\n", offsetof(REQ_Modify_Offset, EOR));
  printf("CMD_Request size %zu\n", sizeof (CMD_Request));
  printf("CMD_Request.version %zu\n", offsetof(CMD_Request, version));
  printf("CMD_Request.pkt_type %zu\n", offsetof(CMD_Request, pkt_type));
  printf("CMD_Request.res1 %zu\n", offsetof(CMD_Request, res1));
  printf("CMD_Request.res2 %zu\n", offsetof(CMD_Request, res2));
  printf("CMD_Request.command %zu\n", offsetof(CMD_Request, command));
  printf("CMD_Request.attempt %zu\n", offsetof(CMD_Request, attempt));
  printf("CMD_Request.sequence %zu\n", offsetof(CMD_Request, sequence));
  printf("CMD_Request.pad1 %zu\n", offsetof(CMD_Request, pad1));
  printf("CMD_Request.pad2 %zu\n", offsetof(CMD_Request, pad2));
  printf("CMD_Request.data %zu\n", offsetof(CMD_Request, data));
  printf("CMD_Request.padding %zu\n", offsetof(CMD_Request, padding));
  printf("RPY_Null size %zu\n", sizeof (RPY_Null));
  printf("RPY_Null.EOR %zu\n", offsetof(RPY_Null, EOR));
  printf("RPY_N_Sources size %zu\n", sizeof (RPY_N_Sources));
  printf("RPY_N_Sources.n_sources %zu\n", offsetof(RPY_N_Sources, n_sources));
  printf("RPY_N_Sources.EOR %zu\n", offsetof(RPY_N_Sources, EOR));
  printf("RPY_Source_Data size %zu\n", sizeof (RPY_Source_Data));
  printf("RPY_Source_Data.ip_addr %zu\n", offsetof(RPY_Source_Data, ip_addr));
  printf("RPY_Source_Data.poll %zu\n", offsetof(RPY_Source_Data, poll));
  printf("RPY_Source_Data.stratum %zu\n", offsetof(RPY_Source_Data, stratum));
  printf("RPY_Source_Data.state %zu\n", offsetof(RPY_Source_Data, state));
  printf("RPY_Source_Data.mode %zu\n", offsetof(RPY_Source_Data, mode));
  printf("RPY_Source_Data.flags %zu\n", offsetof(RPY_Source_Data, flags));
  printf("RPY_Source_Data.reachability %zu\n", offsetof(RPY_Source_Data, reachability));
  printf("RPY_Source_Data.since_sample %zu\n", offsetof(RPY_Source_Data, since_sample));
  printf("RPY_Source_Data.orig_latest_meas %zu\n", offsetof(RPY_Source_Data, orig_latest_meas));
  printf("RPY_Source_Data.latest_meas %zu\n", offsetof(RPY_Source_Data, latest_meas));
  printf("RPY_Source_Data.latest_meas_err %zu\n", offsetof(RPY_Source_Data, latest_meas_err));
  printf("RPY_Source_Data.EOR %zu\n", offsetof(RPY_Source_Data, EOR));
  printf("RPY_Tracking size %zu\n", sizeof (RPY_Tracking));
  printf("RPY_Tracking.ref_id %zu\n", offsetof(RPY_Tracking, ref_id));
  printf("RPY_Tracking.ip_addr %zu\n", offsetof(RPY_Tracking, ip_addr));
  printf("RPY_Tracking.stratum %zu\n", offsetof(RPY_Tracking, stratum));
  printf("RPY_Tracking.leap_status %zu\n", offsetof(RPY_Tracking, leap_status));
  printf("RPY_Tracking.ref_time %zu\n", offsetof(RPY_Tracking, ref_time));
  printf("RPY_Tracking.current_correction %zu\n", offsetof(RPY_Tracking, current_correction));
  printf("RPY_Tracking.last_offset %zu\n", offsetof(RPY_Tracking, last_offset));
  printf("RPY_Tracking.rms_offset %zu\n", offsetof(RPY_Tracking, rms_offset));
  printf("RPY_Tracking.freq_ppm %zu\n", offsetof(RPY_Tracking, freq_ppm));
  printf("RPY_Tracking.resid_freq_ppm %zu\n", offsetof(RPY_Tracking, resid_freq_ppm));
  printf("RPY_Tracking.skew_ppm %zu\n", offsetof(RPY_Tracking, skew_ppm));
  printf("RPY_Tracking.root_delay %zu\n", offsetof(RPY_Tracking, root_delay));
  printf("RPY_Tracking.root_dispersion %zu\n", offsetof(RPY_Tracking, root_dispersion));
  printf("RPY_Tracking.last_update_interval %zu\n", offsetof(RPY_Tracking, last_update_interval));
  printf("RPY_Tracking.EOR %zu\n", offsetof(RPY_Tracking, EOR));
  printf("RPY_Sourcestats size %zu\n", sizeof (RPY_Sourcestats));
  printf("RPY_Sourcestats.ref_id %zu\n", offsetof(RPY_Sourcestats, ref_id));
  printf("RPY_Sourcestats.ip_addr %zu\n", offsetof(RPY_Sourcestats, ip_addr));
  printf("RPY_Sourcestats.n_samples %zu\n", offsetof(RPY_Sourcestats, n_samples));
  printf("RPY_Sourcestats.n_runs %zu\n", offsetof(RPY_Sourcestats, n_runs));
  printf("RPY_Sourcestats.span_seconds %zu\n", offsetof(RPY_Sourcestats, span_seconds));
  printf("RPY_Sourcestats.sd %zu\n", offsetof(RPY_Sourcestats, sd));
  printf("RPY_Sourcestats.resid_freq_ppm %zu\n", offsetof(RPY_Sourcestats, resid_freq_ppm));
  printf("RPY_Sourcestats.skew_ppm %zu\n", offsetof(RPY_Sourcestats, skew_ppm));
  printf("RPY_Sourcestats.est_offset %zu\n", offsetof(RPY_Sourcestats, est_offset));
  printf("RPY_Sourcestats.est_offset_err %zu\n", offsetof(RPY_Sourcestats, est_offset_err));
  printf("RPY_Sourcestats.EOR %zu\n", offsetof(RPY_Sourcestats, EOR));
  printf("RPY_Rtc size %zu\n", sizeof (RPY_Rtc));
  printf("RPY_Rtc.ref_time %zu\n", offsetof(RPY_Rtc, ref_time));
  printf("RPY_Rtc.n_samples %zu\n", offsetof(RPY_Rtc, n_samples));
  printf("RPY_Rtc.n_runs %zu\n", offsetof(RPY_Rtc, n_runs));
  printf("RPY_Rtc.span_seconds %zu\n", offsetof(RPY_Rtc, span_seconds));
  printf("RPY_Rtc.rtc_seconds_fast %zu\n", offsetof(RPY_Rtc, rtc_seconds_fast));
  printf("RPY_Rtc.rtc_gain_rate_ppm %zu\n", offsetof(RPY_Rtc, rtc_gain_rate_ppm));
  printf("RPY_Rtc.EOR %zu\n", offsetof(RPY_Rtc, EOR));
  printf("RPY_ManualTimestamp size %zu\n", sizeof (RPY_ManualTimestamp));
  printf("RPY_ManualTimestamp.offset %zu\n", offsetof(RPY_ManualTimestamp, offset));
  printf("RPY_ManualTimestamp.dfreq_ppm %zu\n", offsetof(RPY_ManualTimestamp, dfreq_ppm));
  printf("RPY_ManualTimestamp.new_afreq_ppm %zu\n", offsetof(RPY_ManualTimestamp, new_afreq_ppm));
  printf("RPY_ManualTimestamp.EOR %zu\n", offsetof(RPY_ManualTimestamp, EOR));
  printf("RPY_ClientAccesses_Client size %zu\n", sizeof (RPY_ClientAccesses_Client));
  printf("RPY_ClientAccesses_Client.ip %zu\n", offsetof(RPY_ClientAccesses_Client, ip));
  printf("RPY_ClientAccesses_Client.ntp_hits %zu\n", offsetof(RPY_ClientAccesses_Client, ntp_hits));
  printf("RPY_ClientAccesses_Client.nke_hits %zu\n", offsetof(RPY_ClientAccesses_Client, nke_hits));
  printf("RPY_ClientAccesses_Client.cmd_hits %zu\n", offsetof(RPY_ClientAccesses_Client, cmd_hits));
  printf("RPY_ClientAccesses_Client.ntp_drops %zu\n", offsetof(RPY_ClientAccesses_Client, ntp_drops));
  printf("RPY_ClientAccesses_Client.nke_drops %zu\n", offsetof(RPY_ClientAccesses_Client, nke_drops));
  printf("RPY_ClientAccesses_Client.cmd_drops %zu\n", offsetof(RPY_ClientAccesses_Client, cmd_drops));
  printf("RPY_ClientAccesses_Client.ntp_interval %zu\n", offsetof(RPY_ClientAccesses_Client, ntp_interval));
  printf("RPY_ClientAccesses_Client.nke_interval %zu\n", offsetof(RPY_ClientAccesses_Client, nke_interval));
  printf("RPY_ClientAccesses_Client.cmd_interval %zu\n", offsetof(RPY_ClientAccesses_Client, cmd_interval));
  printf("RPY_ClientAccesses_Client.ntp_timeout_interval %zu\n", offsetof(RPY_ClientAccesses_Client, ntp_timeout_interval));
  printf("RPY_ClientAccesses_Client.last_ntp_hit_ago %zu\n", offsetof(RPY_ClientAccesses_Client, last_ntp_hit_ago));
  printf("RPY_ClientAccesses_Client.last_nke_hit_ago %zu\n", offsetof(RPY_ClientAccesses_Client, last_nke_hit_ago));
  printf("RPY_ClientAccesses_Client.last_cmd_hit_ago %zu\n", offsetof(RPY_ClientAccesses_Client, last_cmd_hit_ago));
  printf("RPY_ClientAccessesByIndex size %zu\n", sizeof (RPY_ClientAccessesByIndex));
  printf("RPY_ClientAccessesByIndex.n_indices %zu\n", offsetof(RPY_ClientAccessesByIndex, n_indices));
  printf("RPY_ClientAccessesByIndex.next_index %zu\n", offsetof(RPY_ClientAccessesByIndex, next_index));
  printf("RPY_ClientAccessesByIndex.n_clients %zu\n", offsetof(RPY_ClientAccessesByIndex, n_clients));
  printf("RPY_ClientAccessesByIndex.clients %zu\n", offsetof(RPY_ClientAccessesByIndex, clients));
  printf("RPY_ClientAccessesByIndex.EOR %zu\n", offsetof(RPY_ClientAccessesByIndex, EOR));
  printf("RPY_ServerStats size %zu\n", sizeof (RPY_ServerStats));
  printf("RPY_ServerStats.ntp_hits %zu\n", offsetof(RPY_ServerStats, ntp_hits));
  printf("RPY_ServerStats.nke_hits %zu\n", offsetof(RPY_ServerStats, nke_hits));
  printf("RPY_ServerStats.cmd_hits %zu\n", offsetof(RPY_ServerStats, cmd_hits));
  printf("RPY_ServerStats.ntp_drops %zu\n", offsetof(RPY_ServerStats, ntp_drops));
  printf("RPY_ServerStats.nke_drops %zu\n", offsetof(RPY_ServerStats, nke_drops));
  printf("RPY_ServerStats.cmd_drops %zu\n", offsetof(RPY_ServerStats, cmd_drops));
  printf("RPY_ServerStats.log_drops %zu\n", offsetof(RPY_ServerStats, log_drops));
  printf("RPY_ServerStats.ntp_auth_hits %zu\n", offsetof(RPY_ServerStats, ntp_auth_hits));
  printf("RPY_ServerStats.ntp_interleaved_hits %zu\n", offsetof(RPY_ServerStats, ntp_interleaved_hits));
  printf("RPY_ServerStats.ntp_timestamps %zu\n", offsetof(RPY_ServerStats, ntp_timestamps));
  printf("RPY_ServerStats.ntp_span_seconds %zu\n", offsetof(RPY_ServerStats, ntp_span_seconds));
  printf("RPY_ServerStats.ntp_daemon_rx_timestamps %zu\n", offsetof(RPY_ServerStats, ntp_daemon_rx_timestamps));
  printf("RPY_ServerStats.ntp_daemon_tx_timestamps %zu\n", offsetof(RPY_ServerStats, ntp_daemon_tx_timestamps));
  printf("RPY_ServerStats.ntp_kernel_rx_timestamps %zu\n", offsetof(RPY_ServerStats, ntp_kernel_rx_timestamps));
  printf("RPY_ServerStats.ntp_kernel_tx_timestamps %zu\n", offsetof(RPY_ServerStats, ntp_kernel_tx_timestamps));
  printf("RPY_ServerStats.ntp_hw_rx_timestamps %zu\n", offsetof(RPY_ServerStats, ntp_hw_rx_timestamps));
  printf("RPY_ServerStats.ntp_hw_tx_timestamps %zu\n", offsetof(RPY_ServerStats, ntp_hw_tx_timestamps));
  printf("RPY_ServerStats.reserved %zu\n", offsetof(RPY_ServerStats, reserved));
  printf("RPY_ServerStats.EOR %zu\n", offsetof(RPY_ServerStats, EOR));
  printf("RPY_ManualListSample size %zu\n", sizeof (RPY_ManualListSample));
  printf("RPY_ManualListSample.when %zu\n", offsetof(RPY_ManualListSample, when));
  printf("RPY_ManualListSample.slewed_offset %zu\n", offsetof(RPY_ManualListSample, slewed_offset));
  printf("RPY_ManualListSample.orig_offset %zu\n", offsetof(RPY_ManualListSample, orig_offset));
  printf("RPY_ManualListSample.residual %zu\n", offsetof(RPY_ManualListSample, residual));
  printf("RPY_ManualList size %zu\n", sizeof (RPY_ManualList));
  printf("RPY_ManualList.n_samples %zu\n", offsetof(RPY_ManualList, n_samples));
  printf("RPY_ManualList.samples %zu\n", offsetof(RPY_ManualList, samples));
  printf("RPY_ManualList.EOR %zu\n", offsetof(RPY_ManualList, EOR));
  printf("RPY_Activity size %zu\n", sizeof (RPY_Activity));
  printf("RPY_Activity.online %zu\n", offsetof(RPY_Activity, online));
  printf("RPY_Activity.offline %zu\n", offsetof(RPY_Activity, offline));
  printf("RPY_Activity.burst_online %zu\n", offsetof(RPY_Activity, burst_online));
  printf("RPY_Activity.burst_offline %zu\n", offsetof(RPY_Activity, burst_offline));
  printf("RPY_Activity.unresolved %zu\n", offsetof(RPY_Activity, unresolved));
  printf("RPY_Activity.EOR %zu\n", offsetof(RPY_Activity, EOR));
  printf("RPY_Smoothing size %zu\n", sizeof (RPY_Smoothing));
  printf("RPY_Smoothing.flags %zu\n", offsetof(RPY_Smoothing, flags));
  printf("RPY_Smoothing.offset %zu\n", offsetof(RPY_Smoothing, offset));
  printf("RPY_Smoothing.freq_ppm %zu\n", offsetof(RPY_Smoothing, freq_ppm));
  printf("RPY_Smoothing.wander_ppm %zu\n", offsetof(RPY_Smoothing, wander_ppm));
  printf("RPY_Smoothing.last_update_ago %zu\n", offsetof(RPY_Smoothing, last_update_ago));
  printf("RPY_Smoothing.remaining_time %zu\n", offsetof(RPY_Smoothing, remaining_time));
  printf("RPY_Smoothing.EOR %zu\n", offsetof(RPY_Smoothing, EOR));
  printf("RPY_NTPData size %zu\n", sizeof (RPY_NTPData));
  printf("RPY_NTPData.remote_addr %zu\n", offsetof(RPY_NTPData, remote_addr));
  printf("RPY_NTPData.local_addr %zu\n", offsetof(RPY_NTPData, local_addr));
  printf("RPY_NTPData.remote_port %zu\n", offsetof(RPY_NTPData, remote_port));
  printf("RPY_NTPData.leap %zu\n", offsetof(RPY_NTPData, leap));
  printf("RPY_NTPData.version %zu\n", offsetof(RPY_NTPData, version));
  printf("RPY_NTPData.mode %zu\n", offsetof(RPY_NTPData, mode));
  printf("RPY_NTPData.stratum %zu\n", offsetof(RPY_NTPData, stratum));
  printf("RPY_NTPData.poll %zu\n", offsetof(RPY_NTPData, poll));
  printf("RPY_NTPData.precision %zu\n", offsetof(RPY_NTPData, precision));
  printf("RPY_NTPData.root_delay %zu\n", offsetof(RPY_NTPData, root_delay));
  printf("RPY_NTPData.root_dispersion %zu\n", offsetof(RPY_NTPData, root_dispersion));
  printf("RPY_NTPData.ref_id %zu\n", offsetof(RPY_NTPData, ref_id));
  printf("RPY_NTPData.ref_time %zu\n", offsetof(RPY_NTPData, ref_time));
  printf("RPY_NTPData.offset %zu\n", offsetof(RPY_NTPData, offset));
  printf("RPY_NTPData.peer_delay %zu\n", offsetof(RPY_NTPData, peer_delay));
  printf("RPY_NTPData.peer_dispersion %zu\n", offsetof(RPY_NTPData, peer_dispersion));
  printf("RPY_NTPData.response_time %zu\n", offsetof(RPY_NTPData, response_time));
  printf("RPY_NTPData.jitter_asymmetry %zu\n", offsetof(RPY_NTPData, jitter_asymmetry));
  printf("RPY_NTPData.flags %zu\n", offsetof(RPY_NTPData, flags));
  printf("RPY_NTPData.tx_tss_char %zu\n", offsetof(RPY_NTPData, tx_tss_char));
  printf("RPY_NTPData.rx_tss_char %zu\n", offsetof(RPY_NTPData, rx_tss_char));
  printf("RPY_NTPData.total_tx_count %zu\n", offsetof(RPY_NTPData, total_tx_count));
  printf("RPY_NTPData.total_rx_count %zu\n", offsetof(RPY_NTPData, total_rx_count));
  printf("RPY_NTPData.total_valid_count %zu\n", offsetof(RPY_NTPData, total_valid_count));
  printf("RPY_NTPData.total_good_count %zu\n", offsetof(RPY_NTPData, total_good_count));
  printf("RPY_NTPData.total_kernel_tx_ts %zu\n", offsetof(RPY_NTPData, total_kernel_tx_ts));
  printf("RPY_NTPData.total_kernel_rx_ts %zu\n", offsetof(RPY_NTPData, total_kernel_rx_ts));
  printf("RPY_NTPData.total_hw_tx_ts %zu\n", offsetof(RPY_NTPData, total_hw_tx_ts));
  printf("RPY_NTPData.total_hw_rx_ts %zu\n", offsetof(RPY_NTPData, total_hw_rx_ts));
  printf("RPY_NTPData.reserved %zu\n", offsetof(RPY_NTPData, reserved));
  printf("RPY_NTPData.EOR %zu\n", offsetof(RPY_NTPData, EOR));
  printf("RPY_NTPSourceName size %zu\n", sizeof (RPY_NTPSourceName));
  printf("RPY_NTPSourceName.name %zu\n", offsetof(RPY_NTPSourceName, name));
  printf("RPY_NTPSourceName.EOR %zu\n", offsetof(RPY_NTPSourceName, EOR));
  printf("RPY_AuthData size %zu\n", sizeof (RPY_AuthData));
  printf("RPY_AuthData.mode %zu\n", offsetof(RPY_AuthData, mode));
  printf("RPY_AuthData.key_type %zu\n", offsetof(RPY_AuthData, key_type));
  printf("RPY_AuthData.key_id %zu\n", offsetof(RPY_AuthData, key_id));
  printf("RPY_AuthData.key_length %zu\n", offsetof(RPY_AuthData, key_length));
  printf("RPY_AuthData.ke_attempts %zu\n", offsetof(RPY_AuthData, ke_attempts));
  printf("RPY_AuthData.last_ke_ago %zu\n", offsetof(RPY_AuthData, last_ke_ago));
  printf("RPY_AuthData.cookies %zu\n", offsetof(RPY_AuthData, cookies));
  printf("RPY_AuthData.cookie_length %zu\n", offsetof(RPY_AuthData, cookie_length));
  printf("RPY_AuthData.nak %zu\n", offsetof(RPY_AuthData, nak));
  printf("RPY_AuthData.pad %zu\n", offsetof(RPY_AuthData, pad));
  printf("RPY_AuthData.EOR %zu\n", offsetof(RPY_AuthData, EOR));
  printf("RPY_SelectData size %zu\n", sizeof (RPY_SelectData));
  printf("RPY_SelectData.ref_id %zu\n", offsetof(RPY_SelectData, ref_id));
  printf("RPY_SelectData.ip_addr %zu\n", offsetof(RPY_SelectData, ip_addr));
  printf("RPY_SelectData.state_char %zu\n", offsetof(RPY_SelectData, state_char));
  printf("RPY_SelectData.authentication %zu\n", offsetof(RPY_SelectData, authentication));
  printf("RPY_SelectData.leap %zu\n", offsetof(RPY_SelectData, leap));
  printf("RPY_SelectData.pad %zu\n", offsetof(RPY_SelectData, pad));
  printf("RPY_SelectData.conf_options %zu\n", offsetof(RPY_SelectData, conf_options));
  printf("RPY_SelectData.eff_options %zu\n", offsetof(RPY_SelectData, eff_options));
  printf("RPY_SelectData.last_sample_ago %zu\n", offsetof(RPY_SelectData, last_sample_ago));
  printf("RPY_SelectData.score %zu\n", offsetof(RPY_SelectData, score));
  printf("RPY_SelectData.lo_limit %zu\n", offsetof(RPY_SelectData, lo_limit));
  printf("RPY_SelectData.hi_limit %zu\n", offsetof(RPY_SelectData, hi_limit));
  printf("RPY_SelectData.EOR %zu\n", offsetof(RPY_SelectData, EOR));
  printf("CMD_Reply size %zu\n", sizeof (CMD_Reply));
  printf("CMD_Reply.version %zu\n", offsetof(CMD_Reply, version));
  printf("CMD_Reply.pkt_type %zu\n", offsetof(CMD_Reply, pkt_type));
  printf("CMD_Reply.res1 %zu\n", offsetof(CMD_Reply, res1));
  printf("CMD_Reply.res2 %zu\n", offsetof(CMD_Reply, res2));
  printf("CMD_Reply.command %zu\n", offsetof(CMD_Reply, command));
  printf("CMD_Reply.reply %zu\n", offsetof(CMD_Reply, reply));
  printf("CMD_Reply.status %zu\n", offsetof(CMD_Reply, status));
  printf("CMD_Reply.pad1 %zu\n", offsetof(CMD_Reply, pad1));
  printf("CMD_Reply.pad2 %zu\n", offsetof(CMD_Reply, pad2));
  printf("CMD_Reply.pad3 %zu\n", offsetof(CMD_Reply, pad3));
  printf("CMD_Reply.sequence %zu\n", offsetof(CMD_Reply, sequence));
  printf("CMD_Reply.pad4 %zu\n", offsetof(CMD_Reply, pad4));
  printf("CMD_Reply.pad5 %zu\n", offsetof(CMD_Reply, pad5));
  printf("CMD_Reply.data %zu\n", offsetof(CMD_Reply, data));

  memset(&req, 0, sizeof (req));
  memset(&rpy, 0, sizeof (rpy));
  for (v = 4; v <= 6; v++) {
    for (i = 0; i <= N_REQUEST_TYPES + 1; i++) {
      req.version = v;
      req.command = htons(i);
      printf("command %d v%d %d %d\n", i, v, PKL_CommandLength(&req), PKL_CommandPaddingLength(&req));
    }
  }
  for (i = 0; i <= N_REPLY_TYPES + 1; i++) {
    rpy.reply = htons(i);
    printf("reply %d %d\n", i, PKL_ReplyLength(&rpy));
  }
  return 0;
}

/* ---- getdate.c ---- */

static int
probe_getdate(const char *now_arg)
{
  char line[1024];
  time_t now = atol(now_arg), t;
  size_t n;

  while (fgets(line, sizeof (line), stdin)) {
    n = strlen(line);
    if (n > 0 && line[n - 1] == '\n')
      line[n - 1] = '\0';
    t = get_date(line, &now);
    printf("%ld\n", (long)t);
  }
  return 0;
}

/* ---- regress.c, quantiles.c ---- */

static uint64_t xs_state;

static uint64_t
xs_next(void)
{
  xs_state ^= xs_state << 13;
  xs_state ^= xs_state >> 7;
  xs_state ^= xs_state << 17;
  return xs_state;
}

/* A double in [0, 1) */
static double
xs_double(void)
{
  return (double)(xs_next() >> 11) * (1.0 / 9007199254740992.0);
}

/* Fill x, y and w with a line, noise and outliers of one of a few shapes */
static void
make_data(double *x, double *y, double *w, int n)
{
  double b0 = (xs_double() - 0.5) * 1.0e-3, b1 = 1.0 + (xs_double() - 0.5) * 1.0e-4;
  double noise = xs_double() < 0.2 ? 0.0 : 1.0e-6 * xs_double();
  double step = xs_double() < 0.1 ? 0.0 : 1.0 + 16.0 * xs_double();
  int shape = xs_next() % 4, i;

  for (i = 0; i < n; i++) {
    x[i] = -i * step + (shape == 1 ? xs_double() * 0.5 : 0.0);
    y[i] = b0 + b1 * x[i] + (xs_double() - 0.5) * noise;
    if (shape == 2 && xs_double() < 0.2)
      y[i] += (xs_double() - 0.5) * 1.0e-3;
    if (shape == 3)
      y[i] += 1.0e-7 * (i % 5);
    w[i] = shape == 0 ? 1.0 : 0.5 + xs_double();
  }
}

static int
probe_regress(const char *seed, const char *count)
{
  double x[128], y[128], w[128], b0, b1, s2, sb0, sb1, b2;
  int round, n, m, min_samples, new_start, n_runs, dof, best_start, r, i;
  QNT_Instance qnt;

  xs_state = strtoull(seed, NULL, 10) | 1;

  for (round = 0; round < atoi(count); round++) {
    n = 2 + xs_next() % 63;
    m = xs_next() % 2 ? 0 : xs_next() % 64;
    min_samples = xs_next() % 10;
    make_data(x, y, w, n + m);
    printf("round %d n=%d m=%d min=%d\n", round, n, m, min_samples);

    if (n >= 3) {
      RGR_WeightedRegression(x + m, y + m, w + m, n, &b0, &b1, &s2, &sb0, &sb1);
      printf("  wr %.17g %.17g %.17g %.17g %.17g\n", b0, b1, s2, sb0, sb1);
    }

    r = RGR_FindBestRegression(x + m, y + m, w + m, n, m, min_samples,
                               &b0, &b1, &s2, &sb0, &sb1, &new_start, &n_runs, &dof);
    if (r)
      printf("  br %.17g %.17g %.17g %.17g %.17g %d %d %d\n",
             b0, b1, s2, sb0, sb1, new_start, n_runs, dof);
    else
      printf("  br none\n");

    r = RGR_FindBestRobustRegression(x + m, y + m, n, 1.0e-10, &b0, &b1, &n_runs, &best_start);
    if (r)
      printf("  rr %.17g %.17g %d %d\n", b0, b1, n_runs, best_start);
    else
      printf("  rr none\n");

    printf("  med %.17g\n", RGR_FindMedian(y + m, n));

    if (RGR_MultipleRegress(x + m, w + m, y + m, n, &b2))
      printf("  mr %.17g\n", b2);
    else
      printf("  mr none\n");

    printf("  t %.17g chi2 %.17g\n", RGR_GetTCoef(1 + round % 45), RGR_GetChi2Coef(1 + round % 70));
  }

  qnt = QNT_CreateInstance(1, 2, 10, 7, 1000, 1.0e-9);
  srandom(xs_next());
  for (round = 0; round < atoi(count) * 4; round++) {
    QNT_Accumulate(qnt, 1.0e-6 * xs_double() + (xs_double() < 0.05 ? 1.0e-3 : 0.0));
    if (round % 16 == 0 || round < 20)
      printf("qnt %d %.17g %.17g\n", round, QNT_GetQuantile(qnt, QNT_GetMinK(qnt)),
             QNT_GetQuantile(qnt, QNT_GetMaxK(qnt)));
  }
  QNT_Reset(qnt);
  for (i = 0; i < 30; i++) {
    QNT_Accumulate(qnt, xs_double());
    printf("qnt reset %d %.17g\n", i, QNT_GetQuantile(qnt, 2));
  }
  QNT_DestroyInstance(qnt);

  return 0;
}

/* ---- sourcestats.c, samplefilt.c ---- */

static double probe_precision;

double
LCL_GetSysPrecisionAsQuantum(void)
{
  return probe_precision;
}

void
LCL_ReadCookedTime(struct timespec *result, double *err)
{
  clock_gettime(CLOCK_REALTIME, result);
  if (err)
    *err = 0.0;
}

/* The samples' times start at this fixed time in the past */
#define STATS_BASE 1700000000

static void
print_ts(const char *what, const struct timespec *ts)
{
  printf(" %s=%lld.%09ld", what, (long long)ts->tv_sec, ts->tv_nsec);
}

static void
print_sample(const char *what, const NTP_Sample *s)
{
  printf("  %s", what);
  print_ts("t", &s->time);
  printf(" off=%.17g pdel=%.17g pdisp=%.17g rdel=%.17g rdisp=%.17g\n", s->offset,
         s->peer_delay, s->peer_dispersion, s->root_delay, s->root_dispersion);
}

static void
make_sample(NTP_Sample *s, struct timespec *t, double freq, double noise, double true_asym)
{
  double step = xs_double() < 0.05 ? -xs_double() * 100.0 : 1.0 + xs_double() * 1000.0;

  if (xs_double() < 0.02)
    step = 0.0;
  UTI_AddDoubleToTimespec(t, step, t);
  s->time = *t;
  s->offset = freq * (UTI_TimespecToDouble(t) - STATS_BASE) + (xs_double() - 0.5) * noise;
  s->peer_delay = 1.0e-4 + xs_double() * 1.0e-3 * (xs_double() < 0.1 ? 100.0 : 1.0);
  s->peer_dispersion = 1.0e-6 + xs_double() * 1.0e-5;
  s->root_delay = s->peer_delay + (xs_double() < 0.5 ? 0.0 : xs_double() * 1.0e-2);
  s->root_dispersion = s->peer_dispersion + (xs_double() < 0.5 ? 0.0 : xs_double() * 1.0e-3);
  s->offset += true_asym * (s->peer_delay - 1.0e-4);
}

static void
stats_report(SST_Stats st, struct timespec *now)
{
  RPT_SourceReport sr;
  RPT_SourcestatsReport ssr;
  double lo, hi;

  memset(&sr, 0, sizeof sr);
  sr.stratum = 7;
  SST_DoSourceReport(st, &sr, now);
  printf("  sr ago=%lu orig=%.17g meas=%.17g err=%.17g stratum=%d\n", sr.latest_meas_ago,
         sr.orig_latest_meas, sr.latest_meas, sr.latest_meas_err, sr.stratum);
  SST_DoSourcestatsReport(st, &ssr, now);
  printf("  ssr n=%lu runs=%lu span=%lu freq=%.17g skew=%.17g sd=%.17g off=%.17g err=%.17g\n",
         ssr.n_samples, ssr.n_runs, ssr.span_seconds, ssr.resid_freq_ppm, ssr.skew_ppm, ssr.sd,
         ssr.est_offset, ssr.est_offset_err);
  SST_GetFrequencyRange(st, &lo, &hi);
  printf("  range %.17g %.17g asym %.17g samples %d min %d\n", lo, hi,
         SST_GetJitterAsymmetry(st), SST_Samples(st), SST_GetMinSamples(st));
}

static void
stats_dump(SST_Stats st, int min_samples, int max_samples, double min_delay, double asymmetry,
           IPAddr *ip)
{
  char buf[16384];
  FILE *f = tmpfile();
  SST_Stats st2;
  size_t n;
  int r;

  r = SST_SaveToFile(st, f);
  rewind(f);
  n = fread(buf, 1, sizeof buf - 1, f);
  buf[n] = '\0';
  printf("  save %d\n%s", r, buf);
  rewind(f);
  st2 = SST_CreateInstance(0x12345678, ip, min_samples, max_samples, min_delay, asymmetry);
  r = SST_LoadFromFile(st2, f);
  printf("  load %d\n", r);
  if (r) {
    struct timespec now;

    now.tv_sec = STATS_BASE + 50000000;
    now.tv_nsec = 0;
    stats_report(st2, &now);
  }
  SST_DeleteInstance(st2);
  fclose(f);
}

/* A dump file to load: a saved one changed in one of a few ways */
static void
stats_load_bad(SST_Stats st, IPAddr *ip)
{
  static const char *const bad[] = {
    "x\n", "0 0\n", "65 0\n", "2 5000\n1700000001.0 0 0 0 0 0 0\n1700000002.0 0 0 0 0 0 0\n",
    "1 0\n4000000000.0 0 0 0 0 0 0\n", "1 0\n1700000001.0 0 0 2e6 0 0 0\n",
    "2 0\n1700000002.0 0 0 0 0 0 0\n1700000001.0 0 0 0 0 0 0\n", "1 0\n1700000001.0 0 0 0 0 0\n",
    "1 0\n1700000001.0 nan 0 0 0 0 0\n", "1 -7\n  1700000001.5e0\t1e-3 2 3 4 5 6 trailing\n",
    "3 0\n1700000001 1e-3 0 1e-4 1e-6 1e-4 1e-6\n1700000002 1e-3 0 1e-4 1e-6 1e-4 1e-6\n"
    "1700000003 1e-3 0 1e-4 1e-6 1e-4 1e-6\n", NULL
  };
  int i;

  for (i = 0; bad[i]; i++) {
    FILE *f = tmpfile();
    SST_Stats st2 = SST_CreateInstance(0x12345678, ip, 0, 0, 0.0, 1.0);
    int r;

    fputs(bad[i], f);
    rewind(f);
    r = SST_LoadFromFile(st2, f);
    printf("  bad %d load %d samples %d\n", i, r, SST_Samples(st2));
    SST_DeleteInstance(st2);
    fclose(f);
  }
  (void)st;
}

static int
probe_stats(const char *seed, const char *count)
{
  static const double precisions[] = { 1.0e-9, 2.9e-8, 1.0e-6 };
  static IPAddr ip;
  int step, min_samples, max_samples, has_ip, r;
  double min_delay, asymmetry, freq, noise, true_asym = 0.0;
  struct timespec t, now;
  NTP_Sample s, f;
  SST_Stats st = NULL;
  SPF_Instance spf = NULL;

  xs_state = strtoull(seed, NULL, 10) | 1;
  probe_precision = precisions[xs_next() % 3];
  ip.family = IPADDR_INET4;
  ip.addr.in4 = 0xc0a87b01;

  for (step = 0; step < atoi(count); step++) {
    if (!st || xs_double() < 0.01) {
      if (st)
        SST_DeleteInstance(st);
      if (spf)
        SPF_DestroyInstance(spf);
      min_samples = xs_next() % 70;
      max_samples = xs_next() % 4 ? (int)(xs_next() % 70) : (int)(xs_next() % 3);
      min_delay = xs_double() < 0.8 ? 0.0 : xs_double() * 1.0e-3;
      r = xs_next() % 4;
      asymmetry = r == 0 ? 0.0 : r == 1 ? 0.3 : 1.0;
      has_ip = xs_next() % 2;
      freq = (xs_double() - 0.5) * 1.0e-4;
      noise = xs_double() < 0.1 ? 0.0 : xs_double() * 1.0e-3;
      true_asym = xs_double() < 0.5 ? 0.0 : (xs_double() - 0.5) * 1.4;
      st = SST_CreateInstance(0x47505300, has_ip ? &ip : NULL, min_samples, max_samples,
                              min_delay, asymmetry);
      t.tv_sec = STATS_BASE;
      t.tv_nsec = 0;
      {
        int a = xs_next() % 10, b = xs_next() % 300;
        double c = xs_double() < 0.5 ? 0.0 : xs_double() * 1.0e-3, d = xs_double() * 1.2 - 0.1;
        spf = SPF_CreateInstance(a, b, c, d);
      }
      printf("new min=%d max=%d mindelay=%.17g asym=%.17g ip=%d freq=%.17g noise=%.17g"
             " true_asym=%.17g\n", min_samples, max_samples, min_delay, asymmetry, has_ip, freq,
             noise, true_asym);
    }

    make_sample(&s, &t, freq, noise, true_asym);
    printf("step %d\n", step);
    print_sample("sample", &s);
    SST_AccumulateSample(st, &s);
    r = SPF_AccumulateSample(spf, &s);
    printf("  spf acc %d n %d max %d\n", r, SPF_GetNumberOfSamples(spf), SPF_GetMaxSamples(spf));

    if (xs_double() < 0.8) {
      SST_DoNewRegression(st);
      printf("  regression\n");
    }

    UTI_AddDoubleToTimespec(&t, xs_double() * 100.0, &now);
    switch (xs_next() % 9) {
      case 0: {
        /* The data is written also when the source isn't selectable, except
           without samples */
        double lo, hi, dist, sd, first, last;
        r = SST_GetSelectionData(st, &now, &lo, &hi, &dist, &sd, &first, &last);
        if (SST_Samples(st) > 0)
          printf("  sel %d %.17g %.17g %.17g %.17g %.17g %.17g\n", r, lo, hi, dist, sd, first,
                 last);
        else
          printf("  sel none\n");
        break;
      }
      case 1:
        if (SST_Samples(st) > 0) {
          struct timespec ref;
          double off, offsd, fr, frsd, skew, rdel, rdisp;
          SST_GetTrackingData(st, &ref, &off, &offsd, &fr, &frsd, &skew, &rdel, &rdisp);
          print_ts(" trk", &ref);
          printf(" %.17g %.17g %.17g %.17g %.17g %.17g %.17g\n", off, offsd, fr, frsd, skew,
                 rdel, rdisp);
        }
        break;
      case 2: {
        double ago, pred, mind, skew, sd;
        printf("  predict %.17g mindelay %.17g\n", SST_PredictOffset(st, &now),
               SST_MinRoundTripDelay(st));
        if (SST_GetDelayTestData(st, &now, &ago, &pred, &mind, &skew, &sd))
          printf("  delaytest %.17g %.17g %.17g %.17g %.17g\n", ago, pred, mind, skew, sd);
        break;
      }
      case 3:
        stats_report(st, &now);
        break;
      case 4: {
        double dfreq = (xs_double() - 0.5) * 1.0e-5, doffset = (xs_double() - 0.5) * 1.0e-2;
        printf("  slew %.17g %.17g\n", dfreq, doffset);
        SST_SlewSamples(st, &now, dfreq, doffset);
        SPF_SlewSamples(spf, &now, dfreq, doffset);
        break;
      }
      case 5: {
        double doffset = (xs_double() - 0.5) * 1.0e-2, disp = xs_double() * 1.0e-4;
        printf("  correct %.17g disp %.17g\n", doffset, disp);
        SST_CorrectOffset(st, doffset);
        SPF_CorrectOffset(spf, doffset);
        SST_AddDispersion(st, disp);
        SPF_AddDispersion(spf, disp);
        break;
      }
      case 6:
        if (xs_double() < 0.2)
          stats_dump(st, min_samples, max_samples, min_delay, asymmetry, has_ip ? &ip : NULL);
        break;
      case 7:
        if (xs_double() < 0.05)
          stats_load_bad(st, &ip);
        break;
      case 8:
        if (xs_double() < 0.05) {
          SST_ResetInstance(st);
          SPF_DropSamples(spf);
          printf("  reset\n");
        }
        break;
    }

    if (xs_double() < 0.3) {
      r = SPF_GetFilteredSample(spf, &f);
      if (r)
        print_sample("filtered", &f);
      else
        printf("  filtered none\n");
      printf("  spf disp %.17g\n", SPF_GetAvgSampleDispersion(spf));
      if (SPF_GetLastSample(spf, &f))
        print_sample("last", &f);
    }
  }

  if (st)
    SST_DeleteInstance(st);
  if (spf)
    SPF_DestroyInstance(spf);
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
  if (argc >= 3 && !strcmp(argv[1], "getdate"))
    return probe_getdate(argv[2]);
  if (argc >= 2 && !strcmp(argv[1], "layout"))
    return probe_layout();
  if (argc >= 4 && !strcmp(argv[1], "regress"))
    return probe_regress(argv[2], argv[3]);
  if (argc >= 4 && !strcmp(argv[1], "stats"))
    return probe_stats(argv[2], argv[3]);

  fprintf(stderr, "usage: probe conf|keys|util ...\n");
  return 2;
}
