#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include "poly.h"
#include "params.h"
#include "kem.h"
#include "polyvec.h"
#include "symmetric.h"
#include "indcpa.h"

static void write_canary(unsigned char *d)
{
    *((uint64_t *) d) = 0x0123456789ABCDEFULL;
}


static void check_canary(const uint8_t *buf) {
    uint64_t expected = 0x0123456789ABCDEFULL;
    uint64_t actual   = *((const uint64_t *)buf);

    if(actual != expected){
        puts("canary wrong occurs");
    }
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

static void print_poly(const char *name, const poly *p) {
    printf("%s decompressed coefficients (n = %d):\n", name, KYBER_N);

    for (int i = 0; i < KYBER_N; i++) {
        printf("%6d", (int)p->coeffs[i]);
        if ((i + 1) % 16 == 0) {
            printf("   // coeff %3d .. %3d\n", i - 15, i);
        } else {
            printf(" ");
        }
    }
    if (KYBER_N % 16 != 0) {
        printf("\n");
    }
    printf("\n");
}

static void print_polyvec(const char *name, const polyvec *pv) {
    printf("%s: decompressed polyvec with KYBER_K = %d, KYBER_N = %d\n\n", name, KYBER_K, KYBER_N);

    for (int k = 0; k < KYBER_K; k++) {
        char label[32];
        snprintf(label, sizeof(label), "%s[%d]", name, k);
        print_poly(label, &pv->vec[k]);
    }
}



static void print_rho(const uint8_t *rho) {
    printf("(32 bytes):\n");
    for (int i = 0; i < 32; i++) {
        printf("%02x", rho[i]);
        if ((i+1)%32==0) printf("\n");
    }
}


static void print_poly_coeffs_from_bytes(const uint8_t *a) {
    int i;
    polyvec r;
    for(i=0;i<KYBER_K;i++)
        PQCLEAN_MLKEM768_CLEAN_poly_frombytes(&r.vec[i], a+i*KYBER_POLYBYTES);
    print_polyvec("polynomial vector",&r);
}



static void print_pk768(const unsigned char *pk)
{
    printf("===== PK768 =====\n");
    check_canary(pk);
    printf("===== PK768 pk=====\n");
    print_poly_coeffs_from_bytes(pk + 8);
    printf("===== PK768 rho=====\n");
    print_rho(pk + 8 + 384*3);
    check_canary(pk + 8 + 384*3 + 32);
}


static void print_sk768(const unsigned char *sk)
{
    printf("===== SK768 =====\n");
    check_canary(sk);
    printf("===== SK768 sk=====\n");
    print_poly_coeffs_from_bytes(sk + 8);
    printf("===== SK768 pk=====\n");
    print_poly_coeffs_from_bytes(sk + 8 + 384*3);
    printf("===== SK768 rho=====\n");
    print_rho(sk + 8 + 384*3 + 384*3);
    printf("===== SK768 H(PK)=====\n");
    print_rho(sk + 8  + 384*3 + 384*3 + 32);
    printf("===== SK768 z=====\n");
    print_rho(sk + 8  + 384*3 + 384*3 + 32 + 32);
    check_canary(sk + 8 + 384*3 + 384*3 + 32 + 32 +32);
}

static void hexstring_to_bytes(const char *hex, unsigned char *out, size_t outlen) {
    for (size_t i = 0; i < outlen; i++) {
        char high = hex[2 * i];
        char low  = hex[2 * i + 1];

        uint8_t h;
        if (high >= '0' && high <= '9') {
            h = high - '0';
        } else {
            h = (uint8_t)(toupper(high) - 'A' + 10);
        }

        uint8_t l;
        if (low >= '0' && low <= '9') {
            l = low - '0';
        } else {
            l = (uint8_t)(toupper(low) - 'A' + 10);
        }

        out[i] = (uint8_t)((h << 4) | l);
    }
}


static const uint8_t coins[2 * KYBER_SYMBYTES] = {
    0,1,2,3,4,5,6,7,
    8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,
    24,25,26,27,28,29,30,31,
    32,33,34,35,36,37,38,39,
    40,41,42,43,44,45,46,47,
    48,49,50,51,52,53,54,55,
    56,57,58,59,60,61,62,63
};


static int test_key_generation_known(void){
    unsigned char pk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES];
    const char *pk_known = "298aa10d423c8dda069d02bc59e6cdf03a096b8b3da4cab9b80ca4a14907672ccef1ec4faf234a0bc5b7e9d473f2b3133b3b26a1d175cb67a7805919699c02f76531b99c5f89180704bb4ca4535c5b8972679c660a07c5e514b87009c862eb8f5157695efb3fc40a9def6b81c1cc02a249ae4f094ad0d9bd3485c1c1c68080520a7c8c632032cee738154e5c5176c07da56024776a430fe76eacf665a3f7b832102215bc82f10939c8355704336a8fac1d81e4bb0485aa5d7c74d6b59bbe5c5e972a0d8bac411b55b5d5557cd680a1a8f71b4eb86bc48c9a0509731a54bd9d7290b27963e4372dc9b199cfdcac0b01acd28a62395112e4c43648d622c48c8234d01440e8cc376c927f23a5afc9ac0474c662274e424525c8552ece3b3fe26516de901bc7d515bde89558e626c95c80b93342f8010004f39e6c6c94871c5e344cab3966c835f9a96a59afd31c40286b38b1c1a78470bab947518934453ce86736a919f1f5a6d510a86f5454fc3980cb5c765bd2bd5f7b36b1410d6635c8ceb47c4dda0d76a28eac939c71c3024804866c71626658442163c2c22117e50acefce6378a985652302a4ef0c2ce0cc716b7796e2b6b2e3777dfa1ac3da259a31b5a9b530f8cb638a81a62ac301849abaf95a7301bda30068909bfdb7e67dbccbb38a5551a25b1a3a0f685748ad5753d8880f0016c627486166384c5571fe2365900364d038311e2d875db366686932b5ec602430a369e87a6ef5c338786657825bd4c057aceb923eb0935e6905e63b4ced7f80857a773dd64b150d26612ea9ac12052db2017bf1843ccb4b3281b690dc728adfa85c00281b8e3c09287335f856b4fc2892f69a2f57921ada01914c40988662d57769662a786351b9b66493dab79594d986de2100d65ba0ff4ea58b81538d24a4435a258fac25404aa7f41f658b1385065e158dcb60115732720f40459aaac15e406953a90ac52997d1ccd070060efc65db9e653354467fad56ec713c86e7540c423acf2669f52fa6f4ac6888d871ef3e847c029a8aafbb92e17b24aa079b1f419ba6175b442afb11909d4a56b70a0335b28739218aa7c9348e2c3c2f3eb3d15a41e6417c0dd94bfeb21419b311a7bb13a180bbe833218a9a6b17447cc85f225859587a73077049acbcfd44d0f025438e15d1538270d586e1bf83192a9459cf63c0e972f85297679831ecf121509851cb8340f6f107b0fa1a0efd1b36a8189bc085c4f5cb784e553f41b918f80397ce1956f785bee377ca9aa8be6998ada30c26b7c3d8c6b55254cc96203b20c42aee0ac4e1ebb408e49a9e3f879d0ab0785eb7025425d1305a2299c015e120d163b0e19494ce57253d0246d182745cb8197ab7438b3c1bb7972bec5a306eba3567855c014699fef65ae54c770a0d85c18400cf642aedc660777ba4b138502bd5a7812f621f84a48296b98dd4322b6f15828b8a8f0e00a8ba44a53c3a8b143571b0740abd567daf1cde9c79c204b6d5e259d1766a31bbbcb4e6a05cf4502176b301c1c2f41247750157bcec85e809b30a4d60d7747cdd0f5b99aa8c826987517793aaa8080a0b124a8558df72bbe37b75f4edbb6be8216d6c633fb2b2280e25113d8695e43481c3eeb397eb192505229b67a201ea893c3e2cb32da8bc342fa4dea0578";
    const char *sk_known = "27d2a77f33756f61208ef113abe82595873d4abc730e5b5d679529bf6a4ceb6383427231a8612f41550515acba52e48ead8b942833bbe6865d13d14a79d2c5c3e07f0a056d8de7aadfcaba058c493c80b37cab8c562753bb3ba6b6ec8297f885eaa7540d530015a84406e55b1366b577e236ce58a26d8a1eb5a44d542323c2167d9bf4a47f985699ca05bae43b8dec617f02380a3890afd4b8c7ec7ede26553a025f3ce5bc5d7a62130304235cb1ad4836b566b5b863bd9bdb45a2844a7047b6c8d383e448525e040b4dc8a2b48c6c37c96d62d43f3fd88e2881c40a205c9e248f652b592781a779f86880f2a147b67863f391cc1a5a908c0095e07212291e2ef8a36eb9a9c0c6073225b34703a4af049382c47573da68fde9245ad444e31b1fbdb521f1f61f37bc0cef292067e670d28a1ffd904f6f1190a996918a13037a6cabf3c373bf8296cd37ab33ba7746809cc3f8ade1b3639bd57bfcc69650aaaf1de198fc4c0463299e52c461780cc428fc5d04a5c51850cba6c2a5274340675793dda09be44c29e6395c65f85d2a0a7c6df411e6911b1f2cb6c351cd2e875f51b638be776097e93e2f2b2f83da0beef4aa85ba9e763ab64502a0ca5222e9eab5b3b7088ed52060e8c8269b943a71ab0ae1c5b1b687d2e019cf8036bcf9bf6e7bac3aaa36e41660faa4540f2648cd93a189ec5c2dea70bacaaa4ffc906f90810ea1b67bf24f2c78cf6ba881aaea61c0652bff95b1bae4426d1773b9cc2ca82c21e38c636e3b1c523244986b0be8a83f5dd5cf2d54762fb3c5ebf59b8e885302b1ce47033edf760f4e029be40b6d566b19dd758acd5c7412878131244f90172c53f26663c21d905301d48baf91c917cc7779e9d8802cc10d89a3705099a2ad3a3a8896743c1144698093be257dacb66dc785228b912c8d965d14aa28342c3ac4a93fefa532b20945ddc1020139c14d638b908c4ddde9a0645b95b2e4414d40bb79f04413830f15a873c28bb7059c2741002015f20408f058e715b0bf995b5380b7dd325a056ab97e659a2be0cdf6c33731c683a634b771e8c92a139aee4bb0e49c7077321d42fc199f7c1f298ca625d223a5c263a03cc48159b7812665b78637e4e18720b2c29a6b99f42766a4cbc4dc508ba94ba83b89c3a5c78f8bb26bbd9b79beb8c8182490f5793ee5b96013b74b7e169e29d162f1315464ea7d72436d89b755161192c81cc2dd1c8b8bba795ef426ee1cc01c37aaa37b2cff8b0a378b47cbd0b4d49398cfc2712959699fa0bd8cd84666acc61f541b84fa96b9c854e4e75e9144addb44b8566a57dfbb545ce423c03346f2b2c1a91780d152a8de1a4d4c9cacde7392c996888cc2399c02c38b3353adf8acab283924da00a05b76e738c72c930d6cba09ae168990faa1fef2226e780861d416eff402f4f759fc648ab1f97100109087f96e4b148d2cb31e4805314ea0cd95fb023eac0d989474ba4201d7b41d26f5394b217eea5b34b71a8b37931c0e594271e0b7c733257240233e7ba735603e425a87dee77079e37cb28a21764594ce5350d8da2b62a07174943032ec89c98809c73b6423d30c1d283a766a64d89703c3d629b497828d48320c346210797a298aa10d423c8dda069d02bc59e6cdf03a096b8b3da4cab9b80ca4a14907672c";
    unsigned char pk1[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES];
    unsigned char sk1[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES];


    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(pk, sk, coins) != 0) {
        return 1;
    }


    hexstring_to_bytes(pk_known, pk1, sizeof(pk1));
    hexstring_to_bytes(sk_known, sk1, sizeof(sk1));

    int check1 = memcmp(pk,pk1,sizeof(pk1));
    int check2 = memcmp(sk,sk1,sizeof(pk1));

    if ( (check1!=0) || (check2!=0)){
        return 1;
    }
    return 0;
}


static int test_key_generation_random (void){
    unsigned char pk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES+16];
    unsigned char pk1[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk1[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES+16];

    write_canary(pk);
    write_canary(pk+sizeof(pk)-8);
    write_canary(sk);
    write_canary(sk+sizeof(sk)-8);
    write_canary(pk1);
    write_canary(pk1+sizeof(pk1)-8);
    write_canary(sk1);
    write_canary(sk1+sizeof(sk1)-8);

    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk+8, sk+8) != 0) {
        return 1;
    }
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk1+8, sk1+8) != 0) {
        return 1;
    }

    check_canary(pk);
    check_canary(pk+sizeof(pk)-8);
    check_canary(sk);
    check_canary(sk+sizeof(sk)-8);
    check_canary(pk1);
    check_canary(pk1+sizeof(pk1)-8);
    check_canary(sk1);
    check_canary(sk1+sizeof(sk1)-8);

    int check1 = memcmp(pk,pk1,sizeof(pk));
    int check2 = memcmp(sk,sk1,sizeof(sk));

    if ( (check1!=0) || (check2!=0)){
        return 1;
    }
    return 0;
}

static int test_key_generation_print(void){
    unsigned char pk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES+16];

    write_canary(pk);
    write_canary(pk+sizeof(pk)-8);
    write_canary(sk);
    write_canary(sk+sizeof(sk)-8);

    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(pk+8, sk+8, coins) != 0) {
        puts("keypair failed");
        return 1;
    }

    check_canary(pk);
    check_canary(pk+sizeof(pk)-8);
    check_canary(sk);
    check_canary(sk+sizeof(sk)-8);


    print_hex(pk,sizeof(pk));
    print_pk768(pk);
    puts("\n\n\n\n\n\n\n");

    print_hex(sk,sizeof(sk));
    print_sk768(sk);
    puts("\n\n\n\n\n\n\n");
    puts("This is the secret I transformed from bytes to polynomial coefficients");

    polyvec skpv0;
    unsigned int i;
    unsigned int j;
    const uint8_t *sk_bytes = sk+8;
    PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(&skpv0, sk_bytes);
    PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(&skpv0);

    printf("==== skpv (recovered noise from sk) ====\n");
    printf("KYBER_K = %d, KYBER_N = %d\n", KYBER_K, KYBER_N);

    for (i = 0; i < KYBER_K; i++) {
        printf("---- skpv0.vec[%u] (decoded s) ----\n", i);

        const int32_t inv_scale = 3160;
        for (j = 0; j < KYBER_N; j++) {

            int32_t v = skpv0.vec[i].coeffs[j];

            if (v < 0) {
                v += KYBER_Q;
            }

            int32_t s = (v * inv_scale) % KYBER_Q;

            if (s > KYBER_Q / 2) {
                s -= KYBER_Q;
            }

            s = -s;

            printf("%4d", (int16_t)s);
            if ((j + 1) % 16 == 0) {
                printf("\n");
            }
        }
        printf("\n");
    }

    uint8_t nonce = 0;
    polyvec skpv;
    uint8_t buf[2 * KYBER_SYMBYTES];

    memcpy(buf, coins, KYBER_SYMBYTES);
    buf[KYBER_SYMBYTES] = KYBER_K;
    hash_g(buf, buf, KYBER_SYMBYTES + 1);
    const uint8_t *noiseseed  = buf + KYBER_SYMBYTES;
    for (i = 0; i < KYBER_K; i++) {
        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);
    }

    puts("\n\n\n\n\n\n\n");
    printf("==== skpv (original noise from poly_getnoise_eta1) ====\n");
    printf("KYBER_K = %d, KYBER_N = %d\n", KYBER_K, KYBER_N);

    for (i = 0; i < KYBER_K; i++) {
        printf("---- skpv.vec[%u] ----\n", i);
        for (j = 0; j < KYBER_N; j++) {
            printf("%4d,", skpv.vec[i].coeffs[j]);
            if ((j + 1) % 16 == 0) {
                printf("\n");
            }
        }
        printf("\n");
    }

    return 0;
}


int main(void){

    /*
    This is used to test:
    Given the seed used to generating the pk and sk
    Whether the pk and sk generated every time is same and correct
    */
    int i;
    int false=0;
    for (i=0; i<1000; i++){
        int res = test_key_generation_known();
        if(res == 1){
            false=1;
            puts("key generation with same seeds generating different result");
        }
    }
    if(false!=1){
        puts("key generation with same seeds check pass");
    }

    puts("\n\n\n\n\n\n\n");


    /*
    This is used to test:
    Given two different seeds
    Whether the generated two pk and two sk are different
    */
    int count=0;
    for (i=0; i<1000; i++){
        count = count + test_key_generation_random();
    }
    if(count==1000){
        puts("key generation with different seeds check pass");
    }else{
        puts("key generation with different seeds check does not pass");
    }

    puts("\n\n\n\n\n\n\n");

    /*
    This is used to print out the sk and pk

    pk is combined with t and rho
    t are polynomials, so it is printed as coefficient
    rho are 32 bytes, printed as hex form

    sk is combined with s, t, rho, H(pk), z
    s are polynomials with coefficient within a samll range
    */
    test_key_generation_print();

    return 0;

}
