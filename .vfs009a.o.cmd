savedcmd_vfs009a.o := x86_64-linux-gnu-ld -m elf_x86_64 -z noexecstack --no-warn-rwx-segments   -r -o vfs009a.o @vfs009a.mod  ; /usr/src/linux-headers-6.18.9+kali-amd64/tools/objtool/objtool --hacks=jump_label --hacks=noinstr --hacks=skylake --ibt --orc --retpoline --rethunk --sls --static-call --uaccess --prefix=16  --link  --module vfs009a.o

vfs009a.o: $(wildcard /usr/src/linux-headers-6.18.9+kali-amd64/tools/objtool/objtool)
