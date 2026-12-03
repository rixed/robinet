PKG_NAME = robinet
VERSION = 2.0.0

MAKEFLAGS += -j5

LIB_SOURCES  = \
	distribution.ml \
	private.ml \
	condvar.ml \
	clock.ml \
	metric.ml \
	token_bucket.ml \
	log.ml \
	mark.ml \
	tools.ml \
	privileges.ml \
	simTypes.ml \
	capabilities.ml \
	widget.ml \
	generator.ml \
	simulation.ml \
	action.ml \
	ordArray.ml \
	payload.ml \
	peg.ml \
	pcap.ml \
	url.ml \
	http.ml \
	websocket.ml \
	tcp.ml \
	udp.ml \
	ip.ml \
	ip6.ml \
	icmp.ml \
	icmp6.ml \
	dns.ml \
	arp.ml \
	vlan.ml \
	eth.ml \
	dhcp.ml \
	sll.ml \
	tap.ml \
	packet.ml \
	synth.ml \
	firewall.ml \
	kernel_route.ml \
	crafty_ast.ml \
	crafty_value.ml \
	crafty_layers.ml \
	crafty_parser.ml \
	crafty_typing.ml \
	crafty_tree.ml \
	crafty_interp.ml \
	crafty_manual.ml \
	sockopt.ml \
	hub.ml \
	policer.ml \
	host.ml \
	named.ml \
	localhost.ml \
	html.ml \
	browser.ml \
	dhcpd.ml \
	ip_nat.ml \
	router.ml \
	gateway.ml \
	device.ml \
	topology.ml \
	host_config.ml \
	crafty_run.ml \
	netns.ml \
	opache.ml \
	search.ml \
	myadmin_common.ml \
	myadmin_home.ml \
	myadmin_logs.ml \
	myadmin_api.ml \
	myadmin_assets.ml \
	myadmin_ui.ml \
	myadmin.ml \
	wrapper.ml \
	cli.ml

EXAMPLE_SOURCES = \
	examples/admin_demo.ml \
	examples/arp_query.ml \
	examples/beautify_html.ml \
	examples/beautify_mac.ml \
	examples/capecho.ml \
	examples/dns_query.ml \
	examples/http_echo_server.ml \
	examples/http_load.ml \
	examples/http_static_server.ml \
	examples/load_tester.ml \
	examples/pcap_reorder.ml \
	examples/router_frenzy.ml \
	examples/sock_test.ml \
	examples/tcp_test.ml \
	examples/test_dhcp.ml \
	examples/test_ping.ml \
	examples/tunnel.ml \
	examples/wanaplay.ml

TEST_SOURCES = \
	tests/stress.ml

C_SOURCES = \
	pcap_wrap.c \
	eth_vendors.c \
	tap_wrap.c \
	iface_wrap.c \
	sockopt_wrap.c \
	route_wrap.c \
	condvar_wrap.c \
	clock_wrap.c \
	privileges_wrap.c

SOURCES = $(LIB_SOURCES) $(EXAMPLE_SOURCES) $(TEST_SOURCES) robinet.ml crafty.ml

CLIB_SHORT = robinetext
CLIB = lib$(CLIB_SHORT).a
# libpcap elsewhere? Call make with:
# LIBS="-cclib -L/usr/local/lib -cclib -lpcap"
LIBS += -cclib -lpcap
EXAMPLES_BYTE = \
	examples/router_frenzy.byte \
	examples/arp_query.byte \
	examples/tcp_test.byte \
	examples/dns_query.byte \
	examples/http_load.byte \
	examples/sock_test.byte \
	examples/tunnel.byte \
	examples/beautify_html.byte \
	examples/http_echo_server.byte \
	examples/wanaplay.byte \
	examples/test_dhcp.byte \
	examples/http_static_server.byte \
	examples/beautify_mac.byte \
	examples/test_ping.byte \
	examples/capecho.byte \
	examples/load_tester.byte \
	examples/pcap_reorder.byte \
	examples/admin_demo.byte

EXAMPLES_OPT = $(EXAMPLES_BYTE:.byte=.opt)
EXAMPLES = $(EXAMPLES_BYTE) $(EXAMPLES_OPT)

REQUIRES = bitstring ppx_bitstring ppx_deriving.enum ppx_deriving.show batteries yojson ppx_deriving_yojson parsercombinator sha

# The administration interface is written as ordinary files in www/ and
# compiled into the library, so that a robinet program has nothing to install
# beside it and no directory to locate at run time.
# The three libraries the interface is built on, vendored into www/ rather
# than fetched from a CDN at run time: a robinet program must remain a single
# binary that works on a machine with no network. They are committed alongside
# the sources; the `vendor' target below is what puts them there.
PICO_VERSION   = 2.1.1
ALPINE_VERSION = 3.16.3
UPLOT_VERSION  = 1.6.32

VENDORED_ASSETS = www/pico.min.css www/alpine.min.js \
                  www/uplot.min.js www/uplot.min.css

# The coastlines the map draws behind the network, from Natural Earth's
# 1:110m coastline (public domain), coarsened further by coastline.py. Like
# the libraries above it is committed rather than built: see the `coastline'
# target below.
COASTLINE = www/coast.js

# The page and its own script and style, then the coast and those libraries.
# The page is assembled first: what is spliced into it (www/cell-input.html) is
# not an asset of its own.
UI_ASSETS = build/index.html www/app.js www/style.css $(COASTLINE) \
            $(VENDORED_ASSETS)

# Tests that do not fit qtest's inline style: concurrency and the admin API.
# Run them on their own for a longer, harder run:
#   tests/stress.opt <seconds> <threads>
EXTRA_TESTS = tests/stress.opt

include make.common

.PHONY: examples run vendor coastline upgrade artifacts

all: robinet crafty robinet.top examples $(EXTRA_TESTS)

run: robinet.top
	rlwrap ./robinet.top -init robinet.init

$(EXAMPLES_BYTE): $(ARCHIVE)
$(EXAMPLES_OPT): $(XARCHIVE)
$(EXTRA_TESTS): $(XARCHIVE)

# .depend is computed by scanning the sources, and this one is generated: were
# it missing from that scan, nothing would know that myadmin_ui.ml uses it, and
# a change to www/ would leave the two disagreeing about it.
.depend: myadmin_assets.ml crafty_manual.ml

# Fetch the vendored libraries, at the versions pinned above.
#
# Deliberately not a prerequisite of anything: a build must never reach the
# network on its own, and these files are committed. Run it by hand to fetch
# them for the first time, or after changing one of the versions above -- then
# read `git diff' before committing, which is the only check on what a CDN just
# handed us that is worth anything.
CDN = https://cdn.jsdelivr.net/npm

# Fetch $(2) into $(1), leaving whatever is there alone unless the transfer
# succeeded whole: a truncated library would be embedded into the binary and
# fail in the browser, a long way from here.
define fetch
	@curl --fail --silent --show-error --location --output "$(1).part" "$(2)" || \
	   { rm -f "$(1).part" ; exit 1 ; }
	@mv "$(1).part" "$(1)"
endef

vendor:
	@echo 'Fetching Pico $(PICO_VERSION), Alpine $(ALPINE_VERSION) and uPlot $(UPLOT_VERSION) into www/'
	$(call fetch,www/pico.min.css,$(CDN)/@picocss/pico@$(PICO_VERSION)/css/pico.min.css)
	$(call fetch,www/alpine.min.js,$(CDN)/alpinejs@$(ALPINE_VERSION)/dist/cdn.min.js)
	@# The [iife] build, which defines a global: the page loads it with a
	@# plain <script>, not as a module. Named here as the others are.
	$(call fetch,www/uplot.min.js,$(CDN)/uplot@$(UPLOT_VERSION)/dist/uPlot.iife.min.js)
	$(call fetch,www/uplot.min.css,$(CDN)/uplot@$(UPLOT_VERSION)/dist/uPlot.min.css)
	@# Assets are embedded below as {robinet|...|robinet} quoted strings, so
	@# a file containing that delimiter would break the generated source in a
	@# way that says nothing about where it came from. Say it here instead.
	@for f in $(VENDORED_ASSETS) ; do \
	   if grep -q 'robinet' "$$f" ; then \
	     echo "$$f contains \"robinet\", which delimits the embedded assets: myadmin_assets.ml cannot hold it as it stands" >&2 ; \
	     exit 1 ; \
	   fi ; \
	 done
	@ls -l $(VENDORED_ASSETS)

# Rebuild the coastlines. Like `vendor', by hand and not from the build: the
# result is committed, and the shoreline of the world is not a moving target.
NE_CDN = https://naciscdn.org/naturalearth

coastline:
	@echo 'Building $(COASTLINE) from the Natural Earth 1:110m coastline'
	$(call fetch,ne_110m_coastline.zip,$(NE_CDN)/110m/physical/ne_110m_coastline.zip)
	@python3 coastline.py ne_110m_coastline.zip $(COASTLINE)
	@$(RM) ne_110m_coastline.zip
	@ls -l $(COASTLINE)

# The inputs a value is edited through are written once and spliced in wherever
# a value is edited, cppo doing the splicing. [-n] keeps its line directives out
# of the page, which is not OCaml and would show them.
build/index.html: www/index.html www/cell-input.html
	@echo 'Assembling $@'
	@mkdir -p $(@D)
	@cppo -n -I www $< -o $@

myadmin_assets.ml: $(UI_ASSETS)
	@echo 'Embedding $(UI_ASSETS) into $@'
	@{ echo '(* Generated from www/ by the Makefile. Do not edit. *)' ;\
	   echo 'let all = [' ;\
	   for f in $(UI_ASSETS) ; do \
	     echo "  \"$$(basename $$f)\", {robinet|" ;\
	     cat "$$f" ;\
	     echo '|robinet} ;' ;\
	   done ;\
	   echo ']' ;\
	 } > $@

$(CLIB): $(C_SOURCES:.c=.o)
	$(AR) rcs $@ $^

examples: $(EXAMPLES)
	@if which setcap > /dev/null 2>&1 ; then \
	   echo "You should run:" ;\
	   for f in $(EXAMPLES); do \
	     echo "sudo setcap cap_net_raw,cap_net_admin=ep $$f" ;\
	   done ;\
	 fi

robinet.top: $(ARCHIVE)
	$(OCAMLMKTOP) $(WARNS) -o $@ -package "findlib $(REQUIRES)" $(ARCHIVE)
	@if which setcap > /dev/null 2>&1 ; then \
	   echo "You should run:" ;\
	   echo "sudo setcap cap_net_raw,cap_net_admin=ep $@" ;\
	 fi

robinet: robinet.opt
	@ln -f $< $@
	@if which setcap > /dev/null 2>&1 ; then \
	   echo "You should run:" ;\
	   echo "sudo setcap cap_net_raw,cap_net_admin=ep $@" ;\
	 fi

crafty.opt: $(XARCHIVE) crafty.cmx
	$(OCAMLOPT) -o $@ -I . -linkpkg -package "$(REQUIRES)" $(OCAMLOPTFLAGS) $^

# The sections of docs/crafty.md, for `crafty --help', `--reference',
# `--examples' and `--cliref': rendered by pandoc to markdown fit for a terminal
# (tables wrapped to 80 columns), each into a {crafty_manual|...|crafty_manual}
# string named after its title ("4. CLI reference" -> cli_reference). The result is committed, with the
# md5 of the manual it was made from: when the manual is unchanged, whatever
# the dates of the files, nothing is regenerated and pandoc is not needed.
CRAFTY_MANUAL_PANDOC = pandoc -f gfm --columns=80 \
  -t markdown-smart-pipe_tables-simple_tables-multiline_tables-raw_html

crafty_manual.ml: docs/crafty.md
	@sum=$$(md5sum $< | cut -d' ' -f1) ;\
	 if grep -qs "md5 $$sum" $@ ; then touch $@ ; exit 0 ; fi ;\
	 if grep -q '|crafty_manual}' $< ; then \
	   echo "$< contains \"|crafty_manual}\", which ends the strings of $@" >&2 ;\
	   exit 1 ;\
	 fi ;\
	 echo "Generating $@ from $<" ;\
	 if ! $(CRAFTY_MANUAL_PANDOC) $< > $@.md ; then \
	   rm -f $@.md ;\
	   echo "$< changed: regenerating $@ needs pandoc" >&2 ;\
	   exit 1 ;\
	 fi ;\
	 awk -v sum=$$sum ' \
	   BEGIN { print "(* Generated from docs/crafty.md (md5 " sum ") by the Makefile. Do not edit. *)" } \
	   /^## / { \
	     if (name) print "|crafty_manual}\n" ; \
	     sub(/ *\{#.*\}$$/, "") ; sub(/^## *[0-9.]* */, "") ; \
	     name = tolower($$0) ; gsub(/[^a-z0-9]+/, "_", name) ; \
	     printf "let %s = {crafty_manual|", name ; started = 0 ; blanks = 0 ; next } \
	   !name { next } \
	   /^$$/ { if (started) blanks++ ; next } \
	   { for (; blanks > 0 ; blanks--) print "" ; started = 1 ; print } \
	   END { print "|crafty_manual}" }' $@.md > $@.tmp ;\
	 rm -f $@.md ; mv $@.tmp $@

crafty: crafty.opt
	@ln -f $< $@
	@if which setcap > /dev/null 2>&1 ; then \
	   echo "You should run:" ;\
	   echo "sudo setcap cap_net_raw,cap_net_admin=ep $@" ;\
	 fi

MULTIARCH_BUILDER=multi-arch-builder

docker-buildx-builder.ok:
	@docker run --privileged --rm tonistiigi/binfmt --install all
	@if ! docker buildx inspect $(MULTIARCH_BUILDER) >/dev/null 2>&1; then \
	  docker buildx create --use --name $(MULTIARCH_BUILDER) ;\
	fi
	@touch '$@'

LIBPCAP_VERSION=1.10.7

libpcap.tar.gz:
	curl -L -o $@ 'https://github.com/the-tcpdump-group/libpcap/archive/refs/tags/libpcap-$(LIBPCAP_VERSION).tar.gz'

ARTIFACTS_DIR = /tmp/$(PKG_NAME)-artifacts
BINS = robinet crafty
ARCHS = linux_amd64 linux_arm64
PLATFORMS := $(shell echo $(ARCHS) | sed -e 's,_,/,g' -e 's/ /,/g')
ARTIFACTS = $(foreach arch,$(ARCHS),$(addprefix $(arch)/,$(BINS)))

$(ARTIFACTS) &: Dockerfile docker-buildx-builder.ok libpcap.tar.gz
	docker buildx build --builder=$(MULTIARCH_BUILDER) \
	  --platform $(PLATFORMS) --progress=plain \
	  --output type=local,dest=dist -f $< .

artifacts: $(ARTIFACTS)
	git worktree add $(ARTIFACTS_DIR) artifacts
	cp -r dist/* $(ARTIFACTS_DIR)
	git -C $(ARTIFACTS_DIR) add $(^:dist/%=%)
	git -C $(ARTIFACTS_DIR) commit -m "Update artifacts $(date -u +%Y%m%d-%H%M%S)"
	git -C $(ARTIFACTS_DIR) push origin artifacts
	git worktree remove $(ARTIFACTS_DIR)

doc-spec: docs/simulation.html

clean-spec:
	$(RM) examples/*.cm[ioxa] examples/*.o $(EXAMPLES)
	$(RM) tests/*.cm[ioxa] tests/*.o tests/*.annot oUnit-anon.cache $(EXTRA_TESTS)
	$(RM) myadmin_assets.ml robinet crafty
	$(RM) -r build

upgrade: robinet
	@opam reinstall --inplace --no-auto-upgrade --no-self-upgrade .
