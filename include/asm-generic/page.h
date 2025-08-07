/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ASM_GENERIC_PAGE_H
#define __ASM_GENERIC_PAGE_H

#ifndef __ASSEMBLER__
#include <linux/string.h>

/*
 * clear_pages() - clear kernel page range.
 * @addr: start address of page range
 * @npages: number of pages
 *
 * Assumes that (@addr, +@npages) references a kernel region.
 * Does absolutely no exception handling.
 */
#ifndef clear_pages
static inline void clear_pages(void *addr, unsigned int npages)
{
	for (int i = 0; i < npages; i++)
		clear_page(addr + i * PAGE_SIZE);
}
#endif

#ifndef ARCH_PAGE_CONTIG_NR
#define PAGE_CONTIG_NR	1
#else
#define PAGE_CONTIG_NR	ARCH_PAGE_CONTIG_NR
#endif

#endif /* __ASSEMBLER__ */

#endif /* __ASM_GENERIC_PAGE_H */
