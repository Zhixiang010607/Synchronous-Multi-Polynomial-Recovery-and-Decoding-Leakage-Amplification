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
        PQCLEAN_MLKEM512_CLEAN_poly_frombytes(&r.vec[i], a+i*KYBER_POLYBYTES);
    print_polyvec("polynomial vector",&r);
}



static void print_pk512(const unsigned char *pk)
{
    printf("===== PK512 =====\n");
    check_canary(pk);
    printf("===== PK512 pk=====\n");
    print_poly_coeffs_from_bytes(pk + 8);
    printf("===== PK512 rho=====\n");
    print_rho(pk + 8 + 768);
    check_canary(pk + 8 + PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES);
}


static void print_sk512(const unsigned char *sk)
{
    printf("===== SK512 =====\n");
    check_canary(sk);
    printf("===== SK512 sk=====\n");
    print_poly_coeffs_from_bytes(sk + 8);
    printf("===== SK512 pk=====\n");
    print_poly_coeffs_from_bytes(sk + 8 + 768);
    printf("===== SK512 rho=====\n");
    print_rho(sk + 8 + +768 + 768);
    printf("===== SK512 H(PK)=====\n");
    print_rho(sk + 8 + +768 + 768 + 32);
    printf("===== SK512 z=====\n");
    print_rho(sk + 8 + +768 + 768 + 32 + 32);
    check_canary(sk + 8 + +768 + 768 + 32 + 32 +32);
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
    unsigned char pk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES+16];
    const char *pk_known = "efcdab89674523013995815e597d104355cf29aa5333c93251869d5bcdbe487124f602b8b6a66c16c4761648ad765cf5d8006b515e905a7f0ac076b0c62efa328153e7ca5701699f1305f1e6bc6f90b0e49b693512b6ce992a8b8016ddfc1a662c7e3f9619cbd869dd771af30896ccd5918ac6cb77466c5e779996d67ff9aabc97503f2c7b7e2d000d86450fb1807ca4cabda465825a31c789a1b7a491ab3872765d320d0b71920fa213c94093416b83b8124e69f65e62cb5000dcc37aa9a0fff73970c4772f357d24189ca6f5305568c0e2376a3762a68c605e563c5d209572e0fc7532ca294729535567b5fc413c5e8792d2464536cc808f98add74664f141566f9016a90a541829a98a0464ce41a8bb44c2d4fa3c2c209460728ef14a1a7c4c9b98d12203b4cc3529160a9ab2d7838f7ff6b53ae05aa31a7d646b7afa6c45932526a3c3755619be994c211c2a31c05b3447836cb2150be1829dae6b04c5535cff546e392ba797411720f924f490a5ac5495f21356d550b782a64c1688b6b655bcc7842197a434c2f6563b5b7f09a78bcc488232783561d16f4cbab6755400050781570c66604b817ad1252294736e8b01861a4b5a74519b8b6fe51489a5072392e587626c713776575d33806a1c8e2732af97c2680f51666331c4eb8bbc0431c4f96832daf1b3c45528fba153f6c78b1c198702947ccd337727a46fb53ba11de5cb4191346859516cb6ad72400f3cf209b236aef35a580ac87eb3e30fafd66973ca8a7dd2675af41f7a17b61433cd1af80f7708869f665488497980b1ac10a0cdcb636a00ed8681b35e429124ca80350725b85f83a5eac3a4a3cc1600903e65293560b9b336e5af0d529dac1a048119302cb7a9bcc110b94851bf02117f199dc485a852b7473f09b831a6831d5b54c0b790d225cf6bb92d9462a26cdb33dda5123c7aaf0e26a0b83655eea28bf3a8074725018fd6bae4b601cf61baab71a7a3d35197a343e74b4a272c125d540896426d85b7958d3b38a6ba987ec37225c7b44cdb12dde4539b4ab082363683f04bf7a09cc5c41dfe830a1b162e0b324334362f084a14467723344badd000f8d8c537c48f998f05307cebd1ede0b81c3bc59a065a1b6d63b26cefcdab8967452301";
    const char *sk_known = "efcdab896745230170554fd436344f2785b1b3b1bac184b6679003336c26f15a7de878c4825c6be03f3c4a480f75b7486aad31d3a00518623fd207ab528dd62721495835ae0062c367b74a71baf10aad0e8a2902076be31348beb15ccc0957cdebb4aff226756bbc601b6568ab784acbaeb34702f0f86a26202118b22b23f83558776c79c14dba983379c803e0dcc3160a11757030e69c6919798d81eb698a9a4483a99e5a5cb2c31c9a661799f3cc89c790706ea041629045d42a83aed88860e394c69187e2105d28cc14ec393592d67dd00aa43fe8b4eae4414002866b5c713c6a8d7d16cf78b819d6f12e9e5a74233908f0b15e3c4ba8329c5cdda55c84928e3aa8063e5aa9676403f91735b11010c7f593091364dc86445bc804840a9a21724212469f8a7b0ce0ac698eb86cad39a7f4824d9a5163aac21ee6808b053c8a3facb0b6744b5262bbcb26a43f664c8732b64cfc7acf099605f41c796060976ac433833fe00343fb1828300a424741116e4b45bb276ea81129a0db4c6e60bce611101e8c625474925e0222679308a3e7708d1972a7b423eb232851c36d2ed53d3ed3bb7500637061a5dc2292fa1c466c07354683328bec2c1ed2cb5c99b78eca0969038cf7c34dd118724e31cae086206b34302b520f5d177aded5b3cce02acce808ea26bcc072625fdb93f17458a5fc1d4da394380a1f57e9cc66109438a075f0d2813fcc4a199cc76db3823f270b0061594192940411a37ffbafae2c150165cec5c6bf73c595fb92cd15312607da070778652bd9944bc48bc7d1a534338bad0bad6656c5d502ce7850ab1587244eeb58f439ab5e08574a718c8aac3d77c798bba1542733be73448f23fb70c0e5353a27c88322c5218493afbb38086434d6d60a56ba887dd498c3ab26a0870993815aa6a40975f218adca1582d64ffc8652fbb3a9a6fbc304f91945fa4aaef2878fd715df70113d2379f44886f812c83ff2b719a69e1ec74ae4b15accd3aed5a53ce76a7b0982471633b973cb40a1a0015d0a424fa11a479c023017436d2a2900e993eb5a0a067400c7f4aadf201fc4fa31264a63bae95cc8d65c3995815e597d104355cf29aa5333c93251869d5bcdbe487124f602b8b6a66c16c4761648ad765cf5d8006b515e905a7f0ac076b0c62efa328153e7ca5701699f1305f1e6bc6f90b0e49b693512b6ce992a8b8016ddfc1a662c7e3f9619cbd869dd771af30896ccd5918ac6cb77466c5e779996d67ff9aabc97503f2c7b7e2d000d86450fb1807ca4cabda465825a31c789a1b7a491ab3872765d320d0b71920fa213c94093416b83b8124e69f65e62cb5000dcc37aa9a0fff73970c4772f357d24189ca6f5305568c0e2376a3762a68c605e563c5d209572e0fc7532ca294729535567b5fc413c5e8792d2464536cc808f98add74664f141566f9016a90a541829a98a0464ce41a8bb44c2d4fa3c2c209460728ef14a1a7c4c9b98d12203b4cc3529160a9ab2d7838f7ff6b53ae05aa31a7d646b7afa6c45932526a3c3755619be994c211c2a31c05b3447836cb2150be1829dae6b04c5535cff546e392ba797411720f924f490a5ac5495f21356d550b782a64c1688b6b655bcc7842197a434c2f6563b5b7f09a78bcc488232783561d16f4cbab6755400050781570c66604b817ad1252294736e8b01861a4b5a74519b8b6fe51489a5072392e587626c713776575d33806a1c8e2732af97c2680f51666331c4eb8bbc0431c4f96832daf1b3c45528fba153f6c78b1c198702947ccd337727a46fb53ba11de5cb4191346859516cb6ad72400f3cf209b236aef35a580ac87eb3e30fafd66973ca8a7dd2675af41f7a17b61433cd1af80f7708869f665488497980b1ac10a0cdcb636a00ed8681b35e429124ca80350725b85f83a5eac3a4a3cc1600903e65293560b9b336e5af0d529dac1a048119302cb7a9bcc110b94851bf02117f199dc485a852b7473f09b831a6831d5b54c0b790d225cf6bb92d9462a26cdb33dda5123c7aaf0e26a0b83655eea28bf3a8074725018fd6bae4b601cf61baab71a7a3d35197a343e74b4a272c125d540896426d85b7958d3b38a6ba987ec37225c7b44cdb12dde4539b4ab082363683f04bf7a09cc5c41dfe830a1b162e0b324334362f084a14467723344badd000f8d8c537c48f998f05307cebd1ede0b81c3bc59a065a1b6d63b26c82f101ff648063b376e2bb6c5b7455f655a50c2feadade150efa0e0e6f365aea202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3fefcdab8967452301";
    unsigned char pk1[PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk1[PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES+16];

    write_canary(pk);
    write_canary(pk+sizeof(pk)-8);
    write_canary(sk);
    write_canary(sk+sizeof(sk)-8);

    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk+8, sk+8, coins) != 0) {
        return 1;
    }

    check_canary(pk);
    check_canary(pk+sizeof(pk)-8);
    check_canary(sk);
    check_canary(sk+sizeof(sk)-8);

    hexstring_to_bytes(pk_known, pk1, sizeof(pk1));
    hexstring_to_bytes(sk_known, sk1, sizeof(sk1));

    int check1 = memcmp(pk,pk1,sizeof(pk));
    int check2 = memcmp(sk,sk1,sizeof(sk));

    if ( (check1!=0) || (check2!=0)){
        return 1;
    }
    return 0;
}


static int test_key_generation_random (void){
    unsigned char pk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES+16];
    unsigned char pk1[PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk1[PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES+16];

    write_canary(pk);
    write_canary(pk+sizeof(pk)-8);
    write_canary(sk);
    write_canary(sk+sizeof(sk)-8);
    write_canary(pk1);
    write_canary(pk1+sizeof(pk1)-8);
    write_canary(sk1);
    write_canary(sk1+sizeof(sk1)-8);

    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk+8, sk+8) != 0) {
        return 1;
    }
    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk1+8, sk1+8) != 0) {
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
    unsigned char pk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES+16];

    write_canary(pk);
    write_canary(pk+sizeof(pk)-8);
    write_canary(sk);
    write_canary(sk+sizeof(sk)-8);

    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk+8, sk+8, coins) != 0) {
        puts("keypair failed");
        return 1;
    }

    check_canary(pk);
    check_canary(pk+sizeof(pk)-8);
    check_canary(sk);
    check_canary(sk+sizeof(sk)-8);


    print_hex(pk+8,sizeof(pk)-16-32);
    print_pk512(pk);
    puts("\n\n\n\n\n\n\n");
    print_hex(sk+8,768);
    print_sk512(sk);
    puts("\n\n\n\n\n\n\n");
    puts("This is the secret I transformed from bytes to polynomial coefficients");

    polyvec skpv0;
    unsigned int i;
    unsigned int j;
    const uint8_t *sk_bytes = sk+8;
    PQCLEAN_MLKEM512_CLEAN_polyvec_frombytes(&skpv0, sk_bytes);
    PQCLEAN_MLKEM512_CLEAN_polyvec_invntt_tomont(&skpv0);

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
        PQCLEAN_MLKEM512_CLEAN_poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);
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


//static uint8_t hex_to_byte(char high, char low){
//    uint8_t h = (high >= '0' && high <= '9') ? high - '0' :
//                (toupper(high) - 'A' + 10);
//    uint8_t l = (low  >= '0' && low  <= '9') ? low  - '0' :
//                (toupper(low)  - 'A' + 10);
//    return (h << 4) | l;
//}


//static int from_hex(const char *hex, uint8_t *out, size_t out_len){
//    size_t hex_len = strlen(hex);
//    if (hex_len != out_len * 2) return -1; // length mismatch
//
//    for (size_t i = 0; i < out_len; i++){
//        out[i] = hex_to_byte(hex[2*i], hex[2*i + 1]);
//    }
//    return 0;
//}


//    const char *pc_pk = "efcdab89674523013995815e597d104355cf29aa5333c93251869d5bcdbe487124f602b8b6a66c16c4761648ad765cf5d8006b515e905a7f0ac076b0c62efa328153e7ca5701699f1305f1e6bc6f90b0e49b693512b6ce992a8b8016ddfc1a662c7e3f9619cbd869dd771af30896ccd5918ac6cb77466c5e779996d67ff9aabc97503f2c7b7e2d000d86450fb1807ca4cabda465825a31c789a1b7a491ab3872765d320d0b71920fa213c94093416b83b8124e69f65e62cb5000dcc37aa9a0fff73970c4772f357d24189ca6f5305568c0e2376a3762a68c605e563c5d209572e0fc7532ca294729535567b5fc413c5e8792d2464536cc808f98add74664f141566f9016a90a541829a98a0464ce41a8bb44c2d4fa3c2c209460728ef14a1a7c4c9b98d12203b4cc3529160a9ab2d7838f7ff6b53ae05aa31a7d646b7afa6c45932526a3c3755619be994c211c2a31c05b3447836cb2150be1829dae6b04c5535cff546e392ba797411720f924f490a5ac5495f21356d550b782a64c1688b6b655bcc7842197a434c2f6563b5b7f09a78bcc488232783561d16f4cbab6755400050781570c66604b817ad1252294736e8b01861a4b5a74519b8b6fe51489a5072392e587626c713776575d33806a1c8e2732af97c2680f51666331c4eb8bbc0431c4f96832daf1b3c45528fba153f6c78b1c198702947ccd337727a46fb53ba11de5cb4191346859516cb6ad72400f3cf209b236aef35a580ac87eb3e30fafd66973ca8a7dd2675af41f7a17b61433cd1af80f7708869f665488497980b1ac10a0cdcb636a00ed8681b35e429124ca80350725b85f83a5eac3a4a3cc1600903e65293560b9b336e5af0d529dac1a048119302cb7a9bcc110b94851bf02117f199dc485a852b7473f09b831a6831d5b54c0b790d225cf6bb92d9462a26cdb33dda5123c7aaf0e26a0b83655eea28bf3a8074725018fd6bae4b601cf61baab71a7a3d35197a343e74b4a272c125d540896426d85b7958d3b38a6ba987ec37225c7b44cdb12dde4539b4ab082363683f04bf7a09cc5c41dfe830a1b162e0b324334362f084a14467723344badd000f8d8c537c48f998f05307cebd1ede0b81c3bc59a065a1b6d63b26cefcdab8967452301";
//    const char *pc_sk = "efcdab896745230170554fd436344f2785b1b3b1bac184b6679003336c26f15a7de878c4825c6be03f3c4a480f75b7486aad31d3a00518623fd207ab528dd62721495835ae0062c367b74a71baf10aad0e8a2902076be31348beb15ccc0957cdebb4aff226756bbc601b6568ab784acbaeb34702f0f86a26202118b22b23f83558776c79c14dba983379c803e0dcc3160a11757030e69c6919798d81eb698a9a4483a99e5a5cb2c31c9a661799f3cc89c790706ea041629045d42a83aed88860e394c69187e2105d28cc14ec393592d67dd00aa43fe8b4eae4414002866b5c713c6a8d7d16cf78b819d6f12e9e5a74233908f0b15e3c4ba8329c5cdda55c84928e3aa8063e5aa9676403f91735b11010c7f593091364dc86445bc804840a9a21724212469f8a7b0ce0ac698eb86cad39a7f4824d9a5163aac21ee6808b053c8a3facb0b6744b5262bbcb26a43f664c8732b64cfc7acf099605f41c796060976ac433833fe00343fb1828300a424741116e4b45bb276ea81129a0db4c6e60bce611101e8c625474925e0222679308a3e7708d1972a7b423eb232851c36d2ed53d3ed3bb7500637061a5dc2292fa1c466c07354683328bec2c1ed2cb5c99b78eca0969038cf7c34dd118724e31cae086206b34302b520f5d177aded5b3cce02acce808ea26bcc072625fdb93f17458a5fc1d4da394380a1f57e9cc66109438a075f0d2813fcc4a199cc76db3823f270b0061594192940411a37ffbafae2c150165cec5c6bf73c595fb92cd15312607da070778652bd9944bc48bc7d1a534338bad0bad6656c5d502ce7850ab1587244eeb58f439ab5e08574a718c8aac3d77c798bba1542733be73448f23fb70c0e5353a27c88322c5218493afbb38086434d6d60a56ba887dd498c3ab26a0870993815aa6a40975f218adca1582d64ffc8652fbb3a9a6fbc304f91945fa4aaef2878fd715df70113d2379f44886f812c83ff2b719a69e1ec74ae4b15accd3aed5a53ce76a7b0982471633b973cb40a1a0015d0a424fa11a479c023017436d2a2900e993eb5a0a067400c7f4aadf201fc4fa31264a63bae95cc8d65c3995815e597d104355cf29aa5333c93251869d5bcdbe487124f602b8b6a66c16c4761648ad765cf5d8006b515e905a7f0ac076b0c62efa328153e7ca5701699f1305f1e6bc6f90b0e49b693512b6ce992a8b8016ddfc1a662c7e3f9619cbd869dd771af30896ccd5918ac6cb77466c5e779996d67ff9aabc97503f2c7b7e2d000d86450fb1807ca4cabda465825a31c789a1b7a491ab3872765d320d0b71920fa213c94093416b83b8124e69f65e62cb5000dcc37aa9a0fff73970c4772f357d24189ca6f5305568c0e2376a3762a68c605e563c5d209572e0fc7532ca294729535567b5fc413c5e8792d2464536cc808f98add74664f141566f9016a90a541829a98a0464ce41a8bb44c2d4fa3c2c209460728ef14a1a7c4c9b98d12203b4cc3529160a9ab2d7838f7ff6b53ae05aa31a7d646b7afa6c45932526a3c3755619be994c211c2a31c05b3447836cb2150be1829dae6b04c5535cff546e392ba797411720f924f490a5ac5495f21356d550b782a64c1688b6b655bcc7842197a434c2f6563b5b7f09a78bcc488232783561d16f4cbab6755400050781570c66604b817ad1252294736e8b01861a4b5a74519b8b6fe51489a5072392e587626c713776575d33806a1c8e2732af97c2680f51666331c4eb8bbc0431c4f96832daf1b3c45528fba153f6c78b1c198702947ccd337727a46fb53ba11de5cb4191346859516cb6ad72400f3cf209b236aef35a580ac87eb3e30fafd66973ca8a7dd2675af41f7a17b61433cd1af80f7708869f665488497980b1ac10a0cdcb636a00ed8681b35e429124ca80350725b85f83a5eac3a4a3cc1600903e65293560b9b336e5af0d529dac1a048119302cb7a9bcc110b94851bf02117f199dc485a852b7473f09b831a6831d5b54c0b790d225cf6bb92d9462a26cdb33dda5123c7aaf0e26a0b83655eea28bf3a8074725018fd6bae4b601cf61baab71a7a3d35197a343e74b4a272c125d540896426d85b7958d3b38a6ba987ec37225c7b44cdb12dde4539b4ab082363683f04bf7a09cc5c41dfe830a1b162e0b324334362f084a14467723344badd000f8d8c537c48f998f05307cebd1ede0b81c3bc59a065a1b6d63b26c82f101ff648063b376e2bb6c5b7455f655a50c2feadade150efa0e0e6f365aea202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3fefcdab8967452301";
//    uint8_t pc_pk_bytes[KYBER_PUBLICKEYBYTES+16];
//    uint8_t pc_sk_bytes[KYBER_SECRETKEYBYTES+16];
//    from_hex(pc_pk, pc_pk_bytes, sizeof(pc_pk_bytes));
//    from_hex(pc_sk, pc_sk_bytes, sizeof(pc_sk_bytes));
//
//    int cmp_pk = memcmp(pk, pc_pk_bytes, KYBER_PUBLICKEYBYTES+16);
//    int cmp_sk = memcmp(sk, pc_sk_bytes, KYBER_SECRETKEYBYTES+16);
//
//    if (cmp_pk == 0)
//        printf("PK: MATCH!\n");
//    else
//        printf("PK: DIFFER!\n");
//
//    if (cmp_sk == 0)
//        printf("SK: MATCH!\n");
//    else
//        printf("SK: DIFFER!\n");
//
//    printf("public key \n");
//    for (size_t i = 0; i < PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES+16; i++) {
//        printf("%02x", pk[i]);
//    }
//    printf("\n secret key \n");
//
//    for (size_t i = 0; i < PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES+16; i++) {
//        printf("%02x", sk[i]);
//    }
//    printf("\n");
