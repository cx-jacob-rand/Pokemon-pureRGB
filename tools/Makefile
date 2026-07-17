.PHONY: all clean test

CC := gcc
CFLAGS := -O3 -std=c17 -Wall -Wextra -pedantic

tools := \
	gfx \
	make_patch \
	pkmncompress \
	scan_includes

tests := \
	test_make_patch

all: $(tools)
	@:

test: $(tests)
	@for t in $(tests); do ./$$t; done

clean:
	$(RM) $(tools) $(tests)

%: %.c common.h
	$(CC) $(CFLAGS) -o $@ $<
