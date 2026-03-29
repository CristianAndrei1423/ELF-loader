// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <sys/resource.h>
#include <string.h>
#include <sys/auxv.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */

	unsigned char *buffer = elf_contents;

	if (buffer[0] != 0x7F || buffer[1] != 'E' || buffer[2] != 'L' || buffer[3] != 'F') {
		perror("Not a valid ELF file");
		exit(3);
	}

	if (buffer[4] != 0x2) {
		perror("Not a 64-bit ELF");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	Elf64_Ehdr * Elf_header = elf_contents;

	Elf64_Phdr *header = elf_contents + Elf_header->e_phoff;

	int dim_pag = sysconf(_SC_PAGESIZE);

	void *sp = NULL;

	for (unsigned short i = 0; i < Elf_header->e_phnum; i++) {
		//mai intai vedem ce tip de segment este
		//daca e load ne intereseaza

		if (header->p_type != PT_LOAD)
			continue;

		int prots = 0;

		if (header->p_flags & 0x4)
			prots |= PROT_READ;
		if (header->p_flags & 0x2)
			prots |= PROT_WRITE;
		if (header->p_flags & 0x1)
			prots |= PROT_EXEC;

		void *adr_start = (void *)(header->p_vaddr - header->p_vaddr % dim_pag);

		size_t mem_alloc_size = (header->p_vaddr % dim_pag) + header->p_memsz;

		mem_alloc_size = mem_alloc_size + (dim_pag - mem_alloc_size % dim_pag);

		////////////////////daca nu iti merge ar fi bine sa te uiti pe MAP_FIXED
		void *mem_pos = mmap(adr_start, mem_alloc_size,
		PROT_EXEC | PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

		memcpy((void *)header->p_vaddr, elf_contents + header->p_offset, header->p_filesz);
		memset((void *)header->p_vaddr + header->p_filesz, 0, header->p_memsz - header->p_filesz);

		mprotect(mem_pos, mem_alloc_size, prots);

		header++;
	}

	Elf64_auxv_t auxv[] = {
		{AT_PHENT, Elf_header->e_phentsize},
		{AT_PHNUM, Elf_header->e_phnum},
		{AT_PAGESZ, 4096},
		{AT_FLAGS, 0},
		{AT_ENTRY, Elf_header->e_entry},
		{AT_UID, getauxval(AT_UID)},
		{AT_EUID, getauxval(AT_EUID)},
		{AT_SECURE, getauxval(AT_SECURE)},
		{AT_RANDOM, getauxval(AT_RANDOM)},
		{AT_EXECFN, (unsigned long) argv[0]},
		{AT_PLATFORM, getauxval(AT_PLATFORM)},
		{AT_HWCAP2, getauxval(AT_HWCAP2)},
		{AT_HWCAP, getauxval(AT_HWCAP)},
		{AT_CLKTCK, getauxval(AT_CLKTCK)},
		{AT_PHDR, (unsigned long)elf_contents + Elf_header->e_phoff},
		{AT_NULL, 0}
	};

	struct rlimit lim;

	getrlimit(RLIMIT_STACK, &lim);
	void *stack_pointer = mmap(NULL, lim.rlim_cur,
	PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);


	//pt ca trebuie ca fiecare adresa pe 8 bytes
	void *s_cursor_up = (void *)stack_pointer + lim.rlim_cur/2;

	sp = (void *)s_cursor_up;

	memcpy(s_cursor_up, &argc, 4);
	s_cursor_up += 8UL;

	for (int i = 0; i < argc; i++) {
		memcpy(s_cursor_up, &argv[i], 8);
		s_cursor_up += 8UL;
	}
	memset(s_cursor_up, 0, 8);
	s_cursor_up += 8UL;

	int nr_envp = 0;

	while (envp[nr_envp] != NULL)
		nr_envp++;

	for (int i = 0; i < nr_envp; i++) {
		memcpy(s_cursor_up, &envp[i], 8);
		s_cursor_up += 8UL;
	}
	memset(s_cursor_up, 0, 8);
	s_cursor_up += 8UL;

	for (int i = 0; i < 16; i++) {
		memcpy(s_cursor_up, &auxv[i].a_type, 8);
		s_cursor_up += 8UL;
		memcpy(s_cursor_up, &auxv[i].a_un.a_val, 8);
		s_cursor_up += 8UL;
	}
	memset(s_cursor_up, 0, 8);
	s_cursor_up += 8UL;

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void *)Elf_header->e_entry;

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
