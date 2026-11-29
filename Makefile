.PHONY: build test perf clean

CC ?= gcc

CFLAGS := \
	-Wall \
	-Wextra \
	-Werror=unused-result \
	-Wpedantic \
	-Werror \
	-Wmissing-prototypes \
	-Wshadow \
	-Wpointer-arith \
	-Wredundant-decls \
	-Wconversion \
	-Wsign-conversion \
	-Wno-long-long \
	-Wno-unknown-pragmas \
	-Wno-unused-command-line-argument \
	-O3 \
	-march=native \
	-fomit-frame-pointer \
	-std=c99 \
	-pedantic \
	-MMD \
	$(CFLAGS)

BIN_DIR = bin
BIN_TEST = $(BIN_DIR)/test
BIN_PERF = $(BIN_DIR)/perf

$(BIN_DIR)/%: %.c group.c
	mkdir -p $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) -I. $^ -o $@ -lcrypto

build: $(BIN_TEST) $(BIN_PERF)

test: $(BIN_TEST)
	./$(BIN_TEST)

perf: $(BIN_PERF)
	./$(BIN_PERF)

clean:
	rm -rf $(BIN_DIR)
