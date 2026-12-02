# Standalone reproducers for reports/reportN.md (one self-contained reportN.c each).
#
#   make                 build all into ./bin
#   make run             build and run all (each prints its sanitizer report)
#   make run-3           build and run one
#   make ZIP_SRC=/path/to/zip/src run   verify against another tree (e.g. a fix)
#
# Every reproducer uses ASAN+UBSAN unless flags_N below says otherwise (e.g.
# MSAN for uninitialized reads, -Wl,--wrap=malloc for allocation failures).

ZIP_SRC ?= ../src
# make predefines CC=cc (gcc here), so ?= would never apply, and
# gcc has no MemorySanitizer
ifeq ($(origin CC),default)
CC      := clang
endif
BIN     ?= bin
COMMON  := -g -O0 -fno-omit-frame-pointer -include unistd.h -I $(ZIP_SRC)
ASAN    := -fsanitize=address,undefined
MSAN    := -fsanitize=memory -fsanitize-memory-track-origins=2

# report numbers to build; add flags_N := ... for a non-default build
N :=

flags    = $(or $(flags_$(1)),$(ASAN))

all: $(addprefix $(BIN)/report,$(N))

$(BIN)/report%: report%.c $(ZIP_SRC)/zip.c $(ZIP_SRC)/miniz.h $(ZIP_SRC)/zip.h
	@mkdir -p $(BIN)
	$(CC) $(COMMON) $(call flags,$*) -o $@ $< $(ZIP_SRC)/zip.c

# run in $(BIN) so files the reproducers write (repro.zip) stay out of the tree
$(addprefix run-,$(N)): run-%: $(BIN)/report%
	@echo "=== report$*"
	-cd $(BIN) && UBSAN_OPTIONS=print_stacktrace=1 ./report$*; echo "exit status $$?"

run: $(addprefix run-,$(N))

clean:
	rm -rf $(BIN)

.PHONY: all run clean $(addprefix run-,$(N))
.SECONDARY:
