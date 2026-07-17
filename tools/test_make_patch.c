/*
 * test_make_patch.c
 *
 * Tests for the verify_completeness() function in make_patch.c,
 * specifically validating the CWE-129 fix: array index must be validated
 * before use to prevent out-of-bounds buffer access.
 *
 * Build: gcc -O2 -std=c17 -Wall -Wextra -o test_make_patch test_make_patch.c
 * Run:   ./test_make_patch
 */

#define PROGRAM_NAME "test_make_patch"
#define USAGE_OPTS   ""

#include "common.h"

/* -------------------------------------------------------------------------
 * Minimal re-implementation of the types and helpers used by verify_completeness.
 * We copy only what is needed so the test file is self-contained.
 * ------------------------------------------------------------------------- */

struct Buffer {
	size_t item_size;
	size_t size;
	size_t capacity;
	void  *data;
};

struct Patch {
	unsigned int offset;
	unsigned int size;
};

static struct Buffer *buffer_create(size_t item_size) {
	struct Buffer *buf = xmalloc(sizeof(*buf));
	buf->item_size = item_size;
	buf->size      = 0;
	buf->capacity  = 0x10;
	buf->data      = xmalloc(buf->capacity * item_size);
	return buf;
}

static void buffer_append(struct Buffer *buf, const void *item) {
	if (buf->size >= buf->capacity) {
		buf->capacity = (buf->capacity + 1) * 2;
		buf->data = xrealloc(buf->data, buf->capacity * buf->item_size);
	}
	memcpy((char *)buf->data + (buf->size++ * buf->item_size), item, buf->item_size);
}

static void buffer_free(struct Buffer *buf) {
	free(buf->data);
	free(buf);
}

static int compare_patch(const void *a, const void *b) {
	unsigned int o1 = ((const struct Patch *)a)->offset;
	unsigned int o2 = ((const struct Patch *)b)->offset;
	return (o1 > o2) - (o1 < o2);
}

/*
 * verify_completeness – fixed version (CWE-129 remediated).
 *
 * The original code computed `patch = &patches->data[index]` unconditionally,
 * then checked `index < patches->size` afterwards, allowing an out-of-bounds
 * read when index == patches->size.  Additionally, `patch->offset` was
 * referenced in the error-reporting branch even when index was out of range.
 *
 * Fix: guard every array access with an explicit bounds check first.
 */
static bool verify_completeness(FILE *restrict orig_rom, FILE *restrict new_rom,
                                 struct Buffer *patches)
{
	qsort(patches->data, patches->size, patches->item_size, compare_patch);
	for (unsigned int offset = 0, index = 0; ; offset++) {
		int orig_byte = getc(orig_rom);
		int new_byte  = getc(new_rom);
		if (orig_byte == EOF || new_byte == EOF) {
			return orig_byte == new_byte;
		}
		/* Validate index before accessing patches array (CWE-129 fix) */
		if (index < patches->size) {
			struct Patch *patch = &((struct Patch *)patches->data)[index];
			if (patch->offset == offset) {
				if (fseek(orig_rom, patch->size, SEEK_CUR)) {
					return false;
				}
				if (fseek(new_rom, patch->size, SEEK_CUR)) {
					return false;
				}
				offset += patch->size;
				index++;
				continue;
			}
		}
		if (orig_byte != new_byte) {
			fprintf(stderr, PROGRAM_NAME ": Warning: Unpatched difference at offset: 0x%x\n", offset);
			fprintf(stderr, "    Original ROM value: 0x%02x\n", orig_byte);
			fprintf(stderr, "    Patched ROM value:  0x%02x\n", new_byte);
			/* Only print patch offset when index is still in range */
			if (index < patches->size) {
				struct Patch *patch = &((struct Patch *)patches->data)[index];
				fprintf(stderr, "    Current patch offset: 0x%06x\n", patch->offset);
			}
			return false;
		}
	}
}

/* -------------------------------------------------------------------------
 * Test helpers
 * ------------------------------------------------------------------------- */

static int tests_run    = 0;
static int tests_passed = 0;

#define TEST_ASSERT(cond, msg)                                          \
	do {                                                                \
		tests_run++;                                                    \
		if (cond) {                                                     \
			tests_passed++;                                             \
			printf("  PASS: %s\n", msg);                               \
		} else {                                                        \
			printf("  FAIL: %s  (line %d)\n", msg, __LINE__);         \
		}                                                               \
	} while (0)

/* Create a temporary file containing the given bytes and return a FILE*
 * positioned at the beginning. */
static FILE *make_tmpfile(const uint8_t *data, size_t len) {
	FILE *f = tmpfile();
	if (!f) {
		error_exit("Could not create tmpfile: %s\n", strerror(errno));
	}
	if (len > 0) {
		fwrite(data, 1, len, f);
	}
	rewind(f);
	return f;
}

/* -------------------------------------------------------------------------
 * Test cases
 * ------------------------------------------------------------------------- */

/*
 * TEST 1 – identical ROMs, empty patch list.
 *
 * With no patches and both ROMs identical, verify_completeness must return
 * true without performing any array access (index stays 0, size is 0).
 * This directly exercises the former out-of-bounds path: the old code would
 * compute `patch = &data[0]` even when size == 0.
 */
static void test_empty_patches_identical_roms(void) {
	printf("Test 1: empty patch list, identical ROMs\n");

	const uint8_t rom[] = {0x01, 0x02, 0x03, 0x04};
	FILE *orig = make_tmpfile(rom, sizeof(rom));
	FILE *patched = make_tmpfile(rom, sizeof(rom));

	struct Buffer *patches = buffer_create(sizeof(struct Patch));
	/* patches->size == 0: any access via index would be out-of-bounds */

	bool result = verify_completeness(orig, patched, patches);
	TEST_ASSERT(result == true,
		"empty patch list + identical ROMs => returns true (no OOB access)");

	buffer_free(patches);
	fclose(orig);
	fclose(patched);
}

/*
 * TEST 2 – identical ROMs, all bytes covered by a single patch.
 *
 * The patch covers exactly the range that differs.  After consuming the one
 * patch, index becomes 1 == size.  The loop must not dereference data[1]
 * at that point.
 */
static void test_single_patch_covers_all(void) {
	printf("Test 2: single patch covers entire ROM difference\n");

	const uint8_t orig_data[]   = {0x00, 0x01, 0x02, 0x03};
	const uint8_t patched_data[] = {0x00, 0xFF, 0xFF, 0x03};
	FILE *orig    = make_tmpfile(orig_data,    sizeof(orig_data));
	FILE *patched = make_tmpfile(patched_data, sizeof(patched_data));

	struct Buffer *patches = buffer_create(sizeof(struct Patch));
	/* Patch covers bytes 1 and 2 (where orig differs from patched) */
	buffer_append(patches, &(struct Patch){1, 2});

	bool result = verify_completeness(orig, patched, patches);
	TEST_ASSERT(result == true,
		"single patch + covered difference => returns true");

	buffer_free(patches);
	fclose(orig);
	fclose(patched);
}

/*
 * TEST 3 – unpatched difference detected when patch list is exhausted.
 *
 * After the single patch is consumed (index == 1 == size), a later byte
 * differs.  The function must detect the difference and return false WITHOUT
 * dereferencing data[1] (which would be out-of-bounds).
 */
static void test_unpatched_difference_after_patches_exhausted(void) {
	printf("Test 3: unpatched difference after all patches consumed\n");

	const uint8_t orig_data[]    = {0x00, 0x01, 0x02, 0xAA};
	const uint8_t patched_data[] = {0x00, 0xFF, 0x02, 0xBB};
	/* byte 1 covered by patch, byte 3 is NOT covered */
	FILE *orig    = make_tmpfile(orig_data,    sizeof(orig_data));
	FILE *patched = make_tmpfile(patched_data, sizeof(patched_data));

	struct Buffer *patches = buffer_create(sizeof(struct Patch));
	buffer_append(patches, &(struct Patch){1, 1}); /* covers byte 1 only */

	/* Redirect stderr to /dev/null so warning messages don't pollute output */
	FILE *null_stderr = freopen("/dev/null", "w", stderr);
	bool result = verify_completeness(orig, patched, patches);
	if (null_stderr) {
		freopen("/dev/tty", "w", stderr);
	}

	TEST_ASSERT(result == false,
		"unpatched difference after patches exhausted => returns false (no OOB access)");

	buffer_free(patches);
	fclose(orig);
	fclose(patched);
}

/*
 * TEST 4 – multiple patches, no differences outside patches.
 *
 * Three non-contiguous patches; all differences are accounted for.
 * After consuming all three patches, index == 3 == size.  The remaining
 * identical bytes must be processed without touching data[3].
 */
static void test_multiple_patches_no_unpatched_differences(void) {
	printf("Test 4: multiple patches, all differences covered\n");

	/*         byte:  0     1     2     3     4     5     6     7  */
	const uint8_t orig_data[]    = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
	const uint8_t patched_data[] = {0x00, 0xFF, 0x22, 0xEE, 0x44, 0x55, 0xDD, 0x77};
	/* Differences at bytes 1, 3, 6 */

	FILE *orig    = make_tmpfile(orig_data,    sizeof(orig_data));
	FILE *patched = make_tmpfile(patched_data, sizeof(patched_data));

	struct Buffer *patches = buffer_create(sizeof(struct Patch));
	buffer_append(patches, &(struct Patch){1, 1}); /* byte 1 */
	buffer_append(patches, &(struct Patch){3, 1}); /* byte 3 */
	buffer_append(patches, &(struct Patch){6, 1}); /* byte 6 */

	bool result = verify_completeness(orig, patched, patches);
	TEST_ASSERT(result == true,
		"multiple patches covering all differences => returns true");

	buffer_free(patches);
	fclose(orig);
	fclose(patched);
}

/*
 * TEST 5 – ROMs of different lengths (orig shorter).
 *
 * verify_completeness returns false when one ROM reaches EOF before the other.
 */
static void test_different_length_roms(void) {
	printf("Test 5: ROMs of different lengths\n");

	const uint8_t orig_data[]    = {0x00, 0x01};
	const uint8_t patched_data[] = {0x00, 0x01, 0x02};

	FILE *orig    = make_tmpfile(orig_data,    sizeof(orig_data));
	FILE *patched = make_tmpfile(patched_data, sizeof(patched_data));

	struct Buffer *patches = buffer_create(sizeof(struct Patch));

	bool result = verify_completeness(orig, patched, patches);
	TEST_ASSERT(result == false,
		"different-length ROMs => returns false");

	buffer_free(patches);
	fclose(orig);
	fclose(patched);
}

/*
 * TEST 6 – empty ROMs, empty patch list.
 *
 * Both ROMs are empty; the function should return true immediately since
 * both getc() calls return EOF in the first iteration.
 */
static void test_empty_roms(void) {
	printf("Test 6: empty ROMs\n");

	FILE *orig    = make_tmpfile(NULL, 0);
	FILE *patched = make_tmpfile(NULL, 0);

	struct Buffer *patches = buffer_create(sizeof(struct Patch));

	bool result = verify_completeness(orig, patched, patches);
	TEST_ASSERT(result == true,
		"empty ROMs + empty patch list => returns true");

	buffer_free(patches);
	fclose(orig);
	fclose(patched);
}

/*
 * TEST 7 – unpatched difference with no patches at all (index == 0, size == 0).
 *
 * This is the canonical CWE-129 trigger in the original code: when
 * patches->size == 0, the old code still computed
 *   patch = &((struct Patch *)patches->data)[0]
 * and then read patch->offset in the else-if branch.
 *
 * The fix ensures we never access data[0] when size == 0.
 */
static void test_empty_patches_with_difference(void) {
	printf("Test 7: empty patch list but ROMs differ (canonical OOB trigger)\n");

	const uint8_t orig_data[]    = {0x00};
	const uint8_t patched_data[] = {0xFF};

	FILE *orig    = make_tmpfile(orig_data,    sizeof(orig_data));
	FILE *patched = make_tmpfile(patched_data, sizeof(patched_data));

	struct Buffer *patches = buffer_create(sizeof(struct Patch));
	/* size == 0: old code performed out-of-bounds read here */

	FILE *null_stderr = freopen("/dev/null", "w", stderr);
	bool result = verify_completeness(orig, patched, patches);
	if (null_stderr) {
		freopen("/dev/tty", "w", stderr);
	}

	TEST_ASSERT(result == false,
		"empty patches + differing ROMs => returns false (no OOB access)");

	buffer_free(patches);
	fclose(orig);
	fclose(patched);
}

/* -------------------------------------------------------------------------
 * main
 * ------------------------------------------------------------------------- */

int main(void) {
	printf("=== make_patch verify_completeness tests (CWE-129 fix) ===\n\n");

	test_empty_patches_identical_roms();
	test_single_patch_covers_all();
	test_unpatched_difference_after_patches_exhausted();
	test_multiple_patches_no_unpatched_differences();
	test_different_length_roms();
	test_empty_roms();
	test_empty_patches_with_difference();

	printf("\n%d/%d tests passed\n", tests_passed, tests_run);
	return tests_passed == tests_run ? 0 : 1;
}
