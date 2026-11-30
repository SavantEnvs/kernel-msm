/* Known-answer probe for libtraceevent: parse a fixed event format, print a fixed record, and run a
 * filter over it. */
#include <stdio.h>
#include <string.h>
#include "event-parse.h"
#include "trace-seq.h"

static char fmt[] =
"name: kat_event\n"
"ID: 42\n"
"format:\n"
"\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
"\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n"
"\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n"
"\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n"
"\n"
"\tfield:int value;\toffset:8;\tsize:4;\tsigned:1;\n"
"\tfield:char comm[8];\toffset:12;\tsize:8;\tsigned:1;\n"
"\n"
"print fmt: \"comm=%s value=%d hex=0x%x twice=%d\", REC->comm, REC->value, REC->value, REC->value * 2\n";

int main(void)
{
	struct tep_handle *tep = tep_alloc();
	struct tep_event_filter *filt;
	struct tep_record rec;
	struct trace_seq s;
	unsigned char data[20] = { 42, 0, 0, 0, 0x39, 0x05, 0, 0, 0xd2, 0x04, 0, 0, 'm', 'a', 'y', 'h', 'e', 'm', 0, 0 };
	int r;

	tep_set_long_size(tep, 8);
	r = tep_parse_event(tep, fmt, strlen(fmt), "kat");
	printf("parse=%d events=%d\n", r, tep_get_events_count(tep));
	memset(&rec, 0, sizeof(rec));
	rec.data = data;
	rec.size = sizeof(data);
	trace_seq_init(&s);
	tep_print_event(tep, &s, &rec, "%s pid=%d: %s", TEP_PRINT_NAME, TEP_PRINT_PID, TEP_PRINT_INFO);
	trace_seq_terminate(&s);
	printf("%s\n", s.buffer);
	trace_seq_destroy(&s);

	filt = tep_filter_alloc(tep);
	r = tep_filter_add_filter_str(filt, "kat/kat_event: value > 1000 && common_pid == 1337");
	printf("filter add=%d match=%d\n", r, tep_filter_match(filt, &rec));
	tep_filter_reset(filt);
	r = tep_filter_add_filter_str(filt, "kat/kat_event: value < 10");
	printf("filter2 add=%d match=%d\n", r, tep_filter_match(filt, &rec));
	tep_filter_free(filt);
	tep_free(tep);
	return 0;
}
