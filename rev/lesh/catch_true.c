#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
static void hook(void *src, void *dst) {
 DWORD old; VirtualProtect(src,16,PAGE_EXECUTE_READWRITE,&old);
 unsigned char *p=(unsigned char*)src; p[0]=0xe9; *(int32_t*)(p+1)=(char*)dst-((char*)src+5);
 FlushInstructionCache(GetCurrentProcess(),src,5);
}
void __stdcall no_sleep(DWORD ms) { (void)ms; }
LONG WINAPI catcher(EXCEPTION_POINTERS *ep) {
 unsigned char *sp=(unsigned char*)ep->ContextRecord->Esp;
 printf("caught exception %08lx at EIP=%08lx ESP=%08lx\n",
   ep->ExceptionRecord->ExceptionCode,(unsigned long)ep->ContextRecord->Eip,(unsigned long)ep->ContextRecord->Esp);
 for(unsigned char *p=sp-0x200;p<sp+0x200;p++) {
   if(!IsBadReadPtr(p,5) && !memcmp(p,"ASIS{",5)) {
     printf("flag: ");
     for(int i=0;i<128 && !IsBadReadPtr(p+i,1);i++) { putchar(p[i]); if(p[i]=='}') break; }
     putchar('\n'); fflush(stdout); ExitProcess(0);
   }
 }
 fflush(stdout); ExitProcess(2); return EXCEPTION_CONTINUE_SEARCH;
}
int main(void) {
 SetErrorMode(SEM_NOGPFAULTERRORBOX); AddVectoredExceptionHandler(1,catcher);
 hook(GetProcAddress(GetModuleHandleA("kernel32.dll"),"Sleep"),no_sleep);
 FILE *f=fopen("lesh.bin","rb"); if(!f){perror("fopen");return 1;}
 fseek(f,0,SEEK_END);long n=ftell(f);rewind(f);
 unsigned char *p=VirtualAlloc(0,n,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
 fread(p,1,n,f);fclose(f);p[0x2a4]=p[0x2a5]=0x90; p[0x1257]=p[0x1258]=0x90; p[0x135b]=p[0x135c]=0x90; p[0x1600]=0xcc;
 ((void(*)(void))p)();return 0;
}
