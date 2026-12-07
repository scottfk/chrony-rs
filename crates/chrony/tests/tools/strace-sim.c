/*
 * 20261207 - Keep a copy of each node's configuration and arguments - Claude - scottfk
 * 20261207 - Run every node with Rust unless it needs a later phase - Claude - scottfk
 *
 * The simulation runner's CLKNETSIM_CLIENT_WRAPPER (tests/diff_sim.rs).
 *
 * clknetsim's start_client runs every node as `$CLKNETSIM_CLIENT_WRAPPER chronyd
 * ARGS...`. For a chronyd node this picks the C or the Rust chronyd, records the
 * choice, keeps a copy of its configuration and arguments in SIM_STATE/conf.NODE.RUN,
 * and has clknetsim dump the node's packets to tmp/pcap.NODE.RUN (relative to
 * the scenario's directory); anything else runs as it is.
 *
 * It's built as `strace-sim`, and the name matters: it runs with clknetsim.so
 * preloaded, and the preload connects to the simulator as the node unless the
 * process is named strace* or valgrind*. Such a process must not call what clknetsim
 * intercepts that needs the simulator (time, poll, select, sockets), which is why
 * this is plain C and not bash (which reads the time to seed $RANDOM) or Rust (whose
 * start-up polls the standard descriptors).
 *
 * Environment (set by the runner):
 *   SIM_IMPL          c, or rust to run with the Rust chronyd every node that
 *                     doesn't need a later phase (refclocks, the RTC, tempcomp, NTS)
 *   SIM_C_CHRONYD, SIM_RUST_CHRONYD   the two chronyds
 *   SIM_STATE         a directory for the run counters and the `nodes` record
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *
env(const char *name)
{
  const char *v = getenv(name);

  if (!v) {
    fprintf(stderr, "strace-sim: %s not set\n", name);
    exit(100);
  }
  return v;
}

/* The next word of *s (skipping white space), or NULL at the end */
static char *
next_word(char **s)
{
  char *w = *s + strspn(*s, " \t\r\n");

  if (!*w)
    return NULL;
  *s = w + strcspn(w, " \t\r\n");
  if (**s)
    *(*s)++ = '\0';
  return w;
}

/* Whether the configuration needs what a later phase ports: a reference clock, the
   RTC driver, temperature compensation, an NTS server or NTS sources */
static int
needs_later_phase(const char *conf)
{
  static const char *const directives[] = {
    "refclock", "rtcfile", "tempcomp", "ntsservercert", "ntsserverkey", NULL
  };
  char line[4096], *s, *w;
  int i;
  FILE *f = fopen(conf, "r");

  if (!f) {
    perror(conf);
    exit(100);
  }
  while (fgets(line, sizeof line, f)) {
    s = line;
    w = next_word(&s);
    if (!w)
      continue;
    for (i = 0; directives[i]; i++) {
      if (!strcmp(w, directives[i])) {
        fclose(f);
        return 1;
      }
    }
    if (!strcmp(w, "server") || !strcmp(w, "pool") || !strcmp(w, "peer")) {
      while ((w = next_word(&s))) {
        if (!strcmp(w, "nts")) {
          fclose(f);
          return 1;
        }
      }
    }
  }
  fclose(f);
  return 0;
}

int
main(int argc, char **argv)
{
  const char *conf = NULL, *impl = "c", *state, *node;
  char path[4096], pcap[256];
  int i, run = 0, rtc = 0;
  FILE *f;

  if (argc < 2) {
    fprintf(stderr, "strace-sim: no program\n");
    return 100;
  }

  if (strcmp(argv[1], "chronyd") && !(strlen(argv[1]) > 8 &&
                                      !strcmp(argv[1] + strlen(argv[1]) - 8, "/chronyd"))) {
    execvp(argv[1], argv + 1);
    perror(argv[1]);
    return 127;
  }

  for (i = 2; i < argc; i++) {
    if (i + 1 < argc && !strcmp(argv[i], "-f"))
      conf = argv[i + 1];
    /* The RTC driver sets the time from the RTC */
    if (!strcmp(argv[i], "-s"))
      rtc = 1;
  }

  if (!strcmp(env("SIM_IMPL"), "rust") && conf && !rtc && !needs_later_phase(conf))
    impl = "rust";

  state = env("SIM_STATE");
  node = env("CLKNETSIM_NODE");

  snprintf(path, sizeof path, "%s/runs.%s", state, node);
  if ((f = fopen(path, "r"))) {
    if (fscanf(f, "%d", &run) != 1)
      run = 0;
    fclose(f);
  }
  run++;
  if (!(f = fopen(path, "w")) || fprintf(f, "%d\n", run) < 0 || fclose(f)) {
    perror(path);
    return 100;
  }

  snprintf(path, sizeof path, "%s/nodes", state);
  if (!(f = fopen(path, "a")) || fprintf(f, "node %s run %d %s\n", node, run, impl) < 0 ||
      fclose(f)) {
    perror(path);
    return 100;
  }

  snprintf(path, sizeof path, "%s/conf.%s.%d", state, node, run);
  if (!(f = fopen(path, "w"))) {
    perror(path);
    return 100;
  }
  for (i = 1; i < argc; i++)
    fprintf(f, "%s%s", i > 1 ? " " : "# ", argv[i]);
  fprintf(f, "\n");
  if (conf) {
    FILE *c = fopen(conf, "r");
    char line[4096];

    while (c && fgets(line, sizeof line, c))
      fputs(line, f);
    if (c)
      fclose(c);
  }
  if (fclose(f)) {
    perror(path);
    return 100;
  }

  snprintf(pcap, sizeof pcap, "tmp/pcap.%s.%d", node, run);
  setenv("CLKNETSIM_PCAP_DUMP", pcap, 1);

  /* argv[1] stays "chronyd", as start_client would have run it */
  execv(env(!strcmp(impl, "rust") ? "SIM_RUST_CHRONYD" : "SIM_C_CHRONYD"), argv + 1);
  perror("execv");
  return 127;
}
