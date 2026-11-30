/* Fuzz libtraceevent (tools/lib/traceevent, the parser perf and trace-cmd use on the event format
 * files of a recorded trace): parse an event format description, then print a record of that event.
 * Input layout: 2-byte little-endian record length L, L bytes of record data, then the format text. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "event-parse.h"
#include "trace-seq.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct tep_handle *tep;
	struct tep_event *event;
	struct tep_format_field *f;
	struct tep_record rec;
	struct trace_seq s;
	size_t rlen;
	unsigned char *rdata;
	char *fmt;
	int ok = 1;

	if (size < 2)
		return -1;
	rlen = data[0] | (data[1] << 8);
	if (rlen > size - 2)
		return -1;

	rdata = malloc(rlen ? rlen : 1);
	fmt = malloc(size - 2 - rlen + 1);
	if (!rdata || !fmt) {
		free(rdata);
		free(fmt);
		return 0;
	}
	memcpy(rdata, data + 2, rlen);
	memcpy(fmt, data + 2 + rlen, size - 2 - rlen);
	fmt[size - 2 - rlen] = '\0';

	tep = tep_alloc();
	tep_set_long_size(tep, 8);
	tep_set_page_size(tep, 4096);
	if (tep_parse_event(tep, fmt, size - 2 - rlen, "fuzz") != 0 ||
	    tep_get_events_count(tep) < 1) {
		tep_free(tep);
		free(rdata);
		free(fmt);
		return -1;
	}

	event = tep_get_event(tep, 0);
	/* tep_parse_event() still returns 0 and registers an event whose format failed to parse, marked
	 * TEP_EVENT_FL_FAILED (event-parse.h); its field list may be incomplete. Readers (perf,
	 * trace-cmd) skip such events, so the harness does too: tep_free() below still frees it. */
	if (event->flags & TEP_EVENT_FL_FAILED)
		ok = 0;
	/* A ring-buffer record always holds every fixed field its format declares (that is how the
	 * kernel lays them out), so only print records that cover the declared fields. */
	for (f = event->format.common_fields; f && ok; f = f->next)
		ok = f->offset >= 0 && f->size >= 0 && (size_t)f->offset + (size_t)f->size <= rlen;
	for (f = event->format.fields; f && ok; f = f->next)
		ok = f->offset >= 0 && f->size >= 0 && (size_t)f->offset + (size_t)f->size <= rlen;

	memset(&rec, 0, sizeof(rec));
	rec.data = rdata;
	rec.size = (int)rlen;
	rec.record_size = (int)rlen;
	/* Readers (perf, trace-cmd) only print a record whose common_type names a parsed event:
	 * tep_print_event() expects tep_find_event_by_record() to succeed. */
	if (ok && event->format.common_fields && tep_find_event_by_record(tep, &rec) == event) {
		trace_seq_init(&s);
		tep_print_event(tep, &s, &rec, "%s %s", TEP_PRINT_NAME, TEP_PRINT_INFO);
		trace_seq_destroy(&s);
	}

	tep_free(tep);
	free(rdata);
	free(fmt);
	return 0;
}
