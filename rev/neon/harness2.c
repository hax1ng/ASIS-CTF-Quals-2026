#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dlfcn.h>
#include <link.h>
int main(int argc,char**argv){
    void* h=dlopen(argv[1], RTLD_NOW|RTLD_GLOBAL);
    if(!h){ fprintf(stderr,"dlopen err: %s\n", dlerror()); return 1; }
    struct link_map* lm=0; dlinfo(h,RTLD_DI_LINKMAP,&lm);
    uintptr_t base=lm->l_addr; fprintf(stderr,"base=%lx\n",base);
    typedef void(*ctor_t)(void*); typedef void(*load_t)(void*,uint64_t); typedef void(*act_t)(void*,uint8_t,uint64_t);
    ctor_t ctor=(ctor_t)(base+0xd378); load_t load=(load_t)(base+0xd9cc); act_t act=(act_t)(base+0xe198);
    unsigned char* st=calloc(1,0x10000);
    fprintf(stderr,"ctor...\n"); ctor(st);
    fprintf(stderr,"load room 6...\n"); load(st,6);
    static const unsigned char rd[24]={0x40,0x74,0x8d,0x38,0x72,0x85,0x8c,0x60,0xef,0x35,0x08,0x42,0xcd,0x22,0x77,0x75,0xd8,0xee,0x2a,0xc5,0xca,0xc1,0xd4,0x7f};
    memcpy(st+0x149c,rd,8); memcpy(st+0x14a4,rd+8,8); memcpy(st+0x14ac,rd+16,8); st[0x14b4]=0x3f;
    int acts[32]={4,8,5,1,2,9,7,4,4,2,10,4,5,2,6,4, 2,3,1,4,9,6,10,5,4,2,3,4,5,8,5,11};
    for(int i=0;i<32;i++){
        int a=acts[i]; int slot=(a==8||a==9||a==10)?a-7:0;
        memcpy(st+0x149c,rd,8); memcpy(st+0x14a4,rd+8,8); memcpy(st+0x14ac,rd+16,8); st[0x14b4]=0x3f;
        fprintf(stderr,"act %d (a=%d)\n",i,a);
        act(st,(uint8_t)a,(uint64_t)slot);
    }
    fprintf(stderr,"done. auth@0x14b5=%02x\n",st[0x14b5]);
    char* p=*(char**)(st+0x14e0); size_t len=*(size_t*)(st+0x14e8);
    fprintf(stderr,"flag ptr=%p len=%zu\n",(void*)p,len);
    if(st[0x14b5]==1 && p && len<200){ printf("FLAG: "); fwrite(p,1,len,stdout); printf("\n"); }
    printf("hex@0x14e0: "); for(int i=0;i<48;i++)printf("%02x",st[0x14e0+i]); printf("\n");
    return 0;
}
