/*
 * Regression test: runs of slashes in an include glob pattern must not
 * overflow the stack, and must still match as a single slash.
 *
 * glibc glob() releases up through 2.42 recurse once per trailing slash of
 * the pattern or of any directory part of it, so a wildcard, a few thousand
 * slashes and another wildcard exhausted the stack.
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ucl.h"

static bool
parse(const char *conf)
{
	struct ucl_parser *parser;
	bool ok;

	parser = ucl_parser_new(0);
	ok = ucl_parser_add_string(parser, conf, 0);
	ucl_parser_free(parser);
	return ok;
}

int
main(void)
{
	char dir[] = "/tmp/ucl_glob_slashes.XXXXXX";
	char file[PATH_MAX], conf[PATH_MAX + 64], pat[PATH_MAX];
	struct ucl_parser *parser;
	const ucl_object_t *obj;
	FILE *f;
	size_t n;

	if (mkdtemp(dir) == NULL) {
		perror("mkdtemp");
		return EXIT_FAILURE;
	}
	snprintf(file, sizeof(file), "%s/a.conf", dir);
	if ((f = fopen(file, "w")) == NULL) {
		perror("fopen");
		return EXIT_FAILURE;
	}
	fputs("key = value;\n", f);
	fclose(f);

	/* A wildcard, a run of slashes up to PATH_MAX and another wildcard. */
	n = (size_t) snprintf(pat, sizeof(pat), "%s/*", dir);
	while (n < sizeof(pat) - 2)
		pat[n++] = '/';
	pat[n++] = '*';
	pat[n] = '\0';
	snprintf(conf, sizeof(conf), ".include(glob=true,try=true) \"%s\"\n", pat);
	(void) parse(conf);

	/* Repeated slashes still match the file. */
	snprintf(conf, sizeof(conf), ".include(glob=true) \"%s////*.conf\"\n", dir);
	parser = ucl_parser_new(0);
	if (!ucl_parser_add_string(parser, conf, 0)) {
		fprintf(stderr, "include failed: %s\n", ucl_parser_get_error(parser));
		return EXIT_FAILURE;
	}
	obj = ucl_object_lookup(ucl_parser_get_object(parser), "key");
	if (obj == NULL || strcmp(ucl_object_tostring(obj), "value") != 0) {
		fprintf(stderr, "included file not found through repeated slashes\n");
		return EXIT_FAILURE;
	}
	ucl_parser_free(parser);
	unlink(file);
	rmdir(dir);

	return EXIT_SUCCESS;
}
