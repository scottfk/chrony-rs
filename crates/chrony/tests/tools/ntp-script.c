/*
 * 20261207 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261207 - Added the recv-time timestamp for interleaved requests - Claude - scottfk
 * 20261207 - Added SOCK refclock samples over clknetsim's Unix sockets - Claude - scottfk
 *
 * ntp-script: a clknetsim node that sends the NTP and command packets of a
 * script to a server and prints every response, for the hostile-packet
 * scenarios of tests/sim/. Run under clknetsim (LD_PRELOAD=clknetsim.so), so
 * its clock, sockets and waits are simulated, the same in the C and Rust runs.
 *
 * Usage: ntp-script SCRIPT
 *
 * The script has one command per line ('#' starts a comment):
 *
 *   to ADDR PORT            where to send (default 192.168.123.1 123)
 *   bind PORT               a new socket bound to PORT (0: any; default 0)
 *   timeout SECONDS         how long to wait for a response (default 1)
 *   wait SECONDS            let simulated time pass
 *   echo TEXT               print TEXT (a label in the output)
 *   new LVM [STRATUM POLL PRECISION]
 *                           start a 48-byte NTP header with these bytes
 *   org|rx|tx TS            set a timestamp: zero, now, last-org, last-rx,
 *                           last-tx (fields of the last response), recv-time
 *                           (when the last response arrived) or 16 hex digits
 *   ef TYPE BODYHEX         append an extension field (length from the body)
 *   raw HEX                 append bytes
 *   trunc N                 cut the packet to N bytes
 *   mac KEYID ALG KEYHEX [LEN]
 *                           append the key ID and the MAC of the packet so far
 *                           (ALG: MD5, SHA1, SHA256, SHA512, AES128), truncated
 *                           to LEN bytes
 *   send [N [INTERVAL]]     send the packet N times (default 1), INTERVAL seconds
 *                           apart (default 0), printing each response or its absence
 *   unix NODE PORT          where to send SOCK refclock samples: the Unix socket
 *                           PORT of NODE (clknetsim numbers a node's bound Unix
 *                           sockets from 1 in the order they're bound)
 *   sock OFFSET PULSE LEAP [DT [MAGIC [LEN [USEC]]]]
 *                           send a SOCK refclock sample (struct sock_sample): the
 *                           time now + DT seconds (default 0), with USEC as its
 *                           microseconds if given, the offset, pulse and leap
 *                           fields, MAGIC (hex, default 534f434b), cut or padded
 *                           with zeros to LEN bytes (default 40, the whole sample)
 *
 * Output: "send LEN HEX", then "recv LEN HEX" or "none" for each packet, and
 * "sock LEN HEX" for each SOCK sample.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <nettle/cmac.h>
#include <nettle/md5.h>
#include <nettle/sha1.h>
#include <nettle/sha2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define MAX_PACKET 1100
#define JAN_1970 2208988800UL

static unsigned char packet[MAX_PACKET];
static int packet_len;
static unsigned char response[MAX_PACKET];
static int response_len;
static struct timespec response_time;
static int sock_fd = -1;
static struct sockaddr_in dest;
static double timeout = 1.0;
static int unix_fd = -1;
static struct sockaddr_un unix_dest;

/* The SOCK refclock's sample (refclock_sock.c) */
struct sock_sample {
  struct timeval tv;
  double offset;
  int pulse;
  int leap;
  int _pad;
  int magic;
};

static void
die(const char *msg, const char *arg)
{
  fprintf(stderr, "ntp-script: %s%s%s\n", msg, arg ? ": " : "", arg ? arg : "");
  exit(2);
}

static int
hex_to_bytes(const char *hex, unsigned char *out, int max)
{
  int n = 0;
  unsigned int b;

  while (hex[0] && hex[1]) {
    if (n >= max || sscanf(hex, "%2x", &b) != 1)
      die("bad hex", hex);
    out[n++] = b;
    hex += 2;
  }
  if (*hex)
    die("odd hex", hex);
  return n;
}

static void
print_hex(const char *what, const unsigned char *data, int len)
{
  int i;

  printf("%s %d ", what, len);
  for (i = 0; i < len; i++)
    printf("%02x", data[i]);
  printf("\n");
  fflush(stdout);
}

static void
open_socket(int port)
{
  struct sockaddr_in sa;

  if (sock_fd >= 0)
    close(sock_fd);
  sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock_fd < 0)
    die("socket() failed", strerror(errno));
  memset(&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(sock_fd, (struct sockaddr *)&sa, sizeof (sa)) < 0)
    die("bind() failed", strerror(errno));
}

/* Wait for `seconds` of simulated time, returning early with 1 if the socket
   is readable */
static int
wait_for(double seconds, int sock)
{
  struct timeval tv;
  fd_set fds;

  tv.tv_sec = (long)seconds;
  tv.tv_usec = (long)((seconds - tv.tv_sec) * 1e6);
  FD_ZERO(&fds);
  if (sock >= 0)
    FD_SET(sock, &fds);
  return select(sock >= 0 ? sock + 1 : 0, &fds, NULL, NULL, &tv) > 0;
}

static void
set_ts(int offset, const char *spec)
{
  struct timespec now;
  uint32_t hi, lo;

  if (!strcmp(spec, "zero")) {
    memset(packet + offset, 0, 8);
  } else if (!strcmp(spec, "now") || !strcmp(spec, "recv-time")) {
    if (spec[0] == 'n')
      clock_gettime(CLOCK_REALTIME, &now);
    else
      now = response_time;
    hi = htonl((uint32_t)(now.tv_sec + JAN_1970));
    lo = htonl((uint32_t)(now.tv_nsec * 4.294967296));
    memcpy(packet + offset, &hi, 4);
    memcpy(packet + offset + 4, &lo, 4);
  } else if (!strcmp(spec, "last-org")) {
    memcpy(packet + offset, response + 24, 8);
  } else if (!strcmp(spec, "last-rx")) {
    memcpy(packet + offset, response + 32, 8);
  } else if (!strcmp(spec, "last-tx")) {
    memcpy(packet + offset, response + 40, 8);
  } else if (strlen(spec) == 16) {
    hex_to_bytes(spec, packet + offset, 8);
  } else {
    die("bad timestamp", spec);
  }
}

static void
add_mac(char *args)
{
  unsigned char key[64], mac[64];
  char alg[16], keyhex[200];
  unsigned int key_id;
  int key_len, mac_len, len = -1;
  uint32_t id;

  if (sscanf(args, "%u %15s %199s %d", &key_id, alg, keyhex, &len) < 3)
    die("bad mac", args);
  key_len = hex_to_bytes(keyhex, key, sizeof (key));

  if (!strcmp(alg, "MD5")) {
    struct md5_ctx c;
    md5_init(&c);
    md5_update(&c, key_len, key);
    md5_update(&c, packet_len, packet);
    md5_digest(&c, MD5_DIGEST_SIZE, mac);
    mac_len = MD5_DIGEST_SIZE;
  } else if (!strcmp(alg, "SHA1")) {
    struct sha1_ctx c;
    sha1_init(&c);
    sha1_update(&c, key_len, key);
    sha1_update(&c, packet_len, packet);
    sha1_digest(&c, SHA1_DIGEST_SIZE, mac);
    mac_len = SHA1_DIGEST_SIZE;
  } else if (!strcmp(alg, "SHA256")) {
    struct sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, key_len, key);
    sha256_update(&c, packet_len, packet);
    sha256_digest(&c, SHA256_DIGEST_SIZE, mac);
    mac_len = SHA256_DIGEST_SIZE;
  } else if (!strcmp(alg, "SHA512")) {
    struct sha512_ctx c;
    sha512_init(&c);
    sha512_update(&c, key_len, key);
    sha512_update(&c, packet_len, packet);
    sha512_digest(&c, SHA512_DIGEST_SIZE, mac);
    mac_len = SHA512_DIGEST_SIZE;
  } else if (!strcmp(alg, "AES128")) {
    struct cmac_aes128_ctx c;
    if (key_len != 16)
      die("AES128 needs a 16-byte key", keyhex);
    cmac_aes128_set_key(&c, key);
    cmac_aes128_update(&c, packet_len, packet);
    cmac_aes128_digest(&c, CMAC128_DIGEST_SIZE, mac);
    mac_len = CMAC128_DIGEST_SIZE;
  } else {
    die("unknown algorithm", alg);
  }

  if (len >= 0 && len < mac_len)
    mac_len = len;
  if (packet_len + 4 + mac_len > MAX_PACKET)
    die("packet too long", args);

  id = htonl(key_id);
  memcpy(packet + packet_len, &id, 4);
  memcpy(packet + packet_len + 4, mac, mac_len);
  packet_len += 4 + mac_len;
}

static void
send_packet(int count, double interval)
{
  struct sockaddr_in from;
  socklen_t from_len;
  int i, r;

  if (sock_fd < 0)
    open_socket(0);

  for (i = 0; i < count; i++) {
    if (i > 0)
      wait_for(interval, -1);
    print_hex("send", packet, packet_len);
    if (sendto(sock_fd, packet, packet_len, 0, (struct sockaddr *)&dest, sizeof (dest)) < 0)
      die("sendto() failed", strerror(errno));

    if (!wait_for(timeout, sock_fd)) {
      printf("none\n");
      fflush(stdout);
      continue;
    }
    from_len = sizeof (from);
    r = recvfrom(sock_fd, response, sizeof (response), 0, (struct sockaddr *)&from, &from_len);
    if (r < 0)
      die("recvfrom() failed", strerror(errno));
    response_len = r;
    clock_gettime(CLOCK_REALTIME, &response_time);
    print_hex("recv", response, response_len);
  }
}

static void
send_sock_sample(const char *args)
{
  unsigned char buf[sizeof (struct sock_sample) + 16];
  struct sock_sample sample;
  struct timespec now;
  double offset, dt = 0.0, t;
  unsigned int magic = 0x534f434b;
  int pulse, leap, len = sizeof (sample), usec = -1;

  if (sscanf(args, "%lf %d %d %lf %x %d %d", &offset, &pulse, &leap, &dt, &magic, &len, &usec) < 3 ||
      len < 0 || len > (int)sizeof (buf))
    die("bad sock", args);
  if (!unix_dest.sun_path[0])
    die("no unix destination", NULL);

  if (unix_fd < 0) {
    unix_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (unix_fd < 0)
      die("socket() failed", strerror(errno));
  }

  clock_gettime(CLOCK_REALTIME, &now);
  t = now.tv_sec + 1.0e-9 * now.tv_nsec + dt;

  memset(&sample, 0, sizeof (sample));
  sample.tv.tv_sec = (time_t)floor(t);
  sample.tv.tv_usec = usec >= 0 ? usec : (long)((t - floor(t)) * 1e6);
  sample.offset = offset;
  sample.pulse = pulse;
  sample.leap = leap;
  sample.magic = magic;

  memset(buf, 0, sizeof (buf));
  memcpy(buf, &sample, len < (int)sizeof (sample) ? len : (int)sizeof (sample));

  print_hex("sock", buf, len);
  if (sendto(unix_fd, buf, len, 0, (struct sockaddr *)&unix_dest, sizeof (unix_dest)) < 0)
    die("sendto() failed", strerror(errno));
}

int
main(int argc, char **argv)
{
  char line[4096], *cmd, *args, *s;
  unsigned char body[MAX_PACKET];
  unsigned int a, b, c, d;
  int type, len, n;
  double interval;
  FILE *f;

  if (argc != 2)
    die("usage: ntp-script SCRIPT", NULL);
  f = fopen(argv[1], "r");
  if (!f)
    die("can't open", argv[1]);

  memset(&dest, 0, sizeof (dest));
  dest.sin_family = AF_INET;
  dest.sin_port = htons(123);
  inet_pton(AF_INET, "192.168.123.1", &dest.sin_addr);

  while (fgets(line, sizeof (line), f)) {
    if ((s = strchr(line, '#')))
      *s = '\0';
    line[strcspn(line, "\r\n")] = '\0';
    cmd = strtok(line, " \t");
    if (!cmd)
      continue;
    args = strtok(NULL, "");
    if (!args)
      args = "";
    while (*args == ' ' || *args == '\t')
      args++;

    if (!strcmp(cmd, "to")) {
      char addr[64];
      if (sscanf(args, "%63s %u", addr, &a) != 2 || inet_pton(AF_INET, addr, &dest.sin_addr) != 1)
        die("bad to", args);
      dest.sin_port = htons(a);
    } else if (!strcmp(cmd, "bind")) {
      open_socket(atoi(args));
    } else if (!strcmp(cmd, "timeout")) {
      timeout = atof(args);
    } else if (!strcmp(cmd, "wait")) {
      wait_for(atof(args), -1);
    } else if (!strcmp(cmd, "echo")) {
      printf("%s\n", args);
      fflush(stdout);
    } else if (!strcmp(cmd, "new")) {
      int prec = -20;
      b = 0, c = 6;
      n = sscanf(args, "%x %u %u %d", &a, &b, &c, &prec);
      if (n < 1)
        die("bad new", args);
      memset(packet, 0, sizeof (packet));
      packet[0] = a;
      packet[1] = b;
      packet[2] = c;
      packet[3] = (signed char)prec;
      packet_len = 48;
    } else if (!strcmp(cmd, "org")) {
      set_ts(24, args);
    } else if (!strcmp(cmd, "rx")) {
      set_ts(32, args);
    } else if (!strcmp(cmd, "tx")) {
      set_ts(40, args);
    } else if (!strcmp(cmd, "ef")) {
      char hex[2 * MAX_PACKET + 1] = "";
      if (sscanf(args, "%x %2200s", &d, hex) < 1)
        die("bad ef", args);
      type = d;
      len = hex_to_bytes(hex, body, sizeof (body));
      if (packet_len + 4 + len > MAX_PACKET)
        die("packet too long", args);
      packet[packet_len] = type >> 8;
      packet[packet_len + 1] = type;
      packet[packet_len + 2] = (4 + len) >> 8;
      packet[packet_len + 3] = 4 + len;
      memcpy(packet + packet_len + 4, body, len);
      packet_len += 4 + len;
    } else if (!strcmp(cmd, "raw")) {
      packet_len += hex_to_bytes(args, packet + packet_len, MAX_PACKET - packet_len);
    } else if (!strcmp(cmd, "trunc")) {
      packet_len = atoi(args);
      if (packet_len < 0 || packet_len > MAX_PACKET)
        die("bad trunc", args);
    } else if (!strcmp(cmd, "mac")) {
      add_mac(args);
    } else if (!strcmp(cmd, "unix")) {
      if (sscanf(args, "%u %u", &a, &b) != 2)
        die("bad unix", args);
      memset(&unix_dest, 0, sizeof (unix_dest));
      unix_dest.sun_family = AF_UNIX;
      snprintf(unix_dest.sun_path, sizeof (unix_dest.sun_path), "/clknetsim/unix/%u:%u", a, b);
    } else if (!strcmp(cmd, "sock")) {
      send_sock_sample(args);
    } else if (!strcmp(cmd, "send")) {
      n = 1;
      interval = 0.0;
      sscanf(args, "%d %lf", &n, &interval);
      send_packet(n, interval);
    } else {
      die("unknown command", cmd);
    }
  }

  fclose(f);
  printf("done\n");
  fflush(stdout);

  /* Wait for the end of the simulation */
  while (1)
    wait_for(1000.0, -1);
}
