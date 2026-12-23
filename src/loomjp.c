/* LOOM（Steam 版）日本語化 DLL（winmm.dll の代理）
 *  ゲームのファイルは書き換えない。DLL と LOOM_JP を消せば英語に戻る。
 *  書き換える場所は固定の番地で持たず、起動した後のメモリを署名で探して決める（sigs.h）。
 */
#define SIGS_TABLE
#include "loomjp.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "minhook/include/MinHook.h"

void proxy_init(void);
char g_dir[MAX_PATH];
uint32_t g_addr[S_COUNT];
static uint32_t g_text_lo, g_text_hi;

static void wr_mem(uint32_t a, const void *p, int n)
{
    DWORD old;
    VirtualProtect((void *)a, n, PAGE_EXECUTE_READWRITE, &old);
    memcpy((void *)a, p, n);
    VirtualProtect((void *)a, n, old, &old);
}

/* exe の IAT を書き換える */
int iat_hook(HMODULE mod, const char *dll, const char *fn, void *nf, void **old)
{
    uint8_t *b = (uint8_t *)mod;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(b + dd.VirtualAddress);
    if (!dd.VirtualAddress) return 0;
    for (; d->Name; d++) {
        IMAGE_THUNK_DATA *ot, *t;
        if (_stricmp((char *)(b + d->Name), dll) || !d->OriginalFirstThunk) continue;
        ot = (IMAGE_THUNK_DATA *)(b + d->OriginalFirstThunk);
        t = (IMAGE_THUNK_DATA *)(b + d->FirstThunk);
        for (; ot->u1.AddressOfData; ot++, t++) {
            if (IMAGE_SNAP_BY_ORDINAL(ot->u1.Ordinal)) continue;
            if (strcmp((char *)((IMAGE_IMPORT_BY_NAME *)(b + ot->u1.AddressOfData))->Name, fn)) continue;
            if (old) *old = (void *)t->u1.Function;
            { uint32_t v = (uint32_t)nf; wr_mem((uint32_t)&t->u1.Function, &v, 4); }
            return 1;
        }
    }
    return 0;
}

/* ---- 検索式の位置決め: 一致がちょうど 1 か所のときだけ採る ---- */
static uint32_t sig_find(const Sig *g)
{
    uint8_t b[200], m[200]; int n = 0, hits = 0, i; const char *p = g->pat; uint32_t a, hit = 0;
    while (*p && n < 200) {
        if (*p == ' ') { p++; continue; }
        if (p[0] == '?') { b[n] = 0; m[n++] = 0; p += 2; continue; }
        { char h[3]; h[0] = p[0]; h[1] = p[1]; h[2] = 0; b[n] = (uint8_t)strtoul(h, 0, 16); m[n++] = 1; p += 2; }
    }
    for (a = g_text_lo; a + n <= g_text_hi; a++) {
        const uint8_t *c = (const uint8_t *)a;
        if (c[0] != b[0]) continue;
        for (i = 0; i < n; i++) if (m[i] && c[i] != b[i]) break;
        if (i < n) continue;
        if (++hits > 1) break;
        hit = a;
    }
    if (hits != 1) { glog("sig %s: %d hits", g->name, hits); return 0; }
    return g->kind ? *(uint32_t *)(hit + g->off) : hit + g->off;
}

static int resolve(void)
{
    HMODULE exe = GetModuleHandleA(0);
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)((char *)exe + ((IMAGE_DOS_HEADER *)exe)->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(h);
    uint32_t lo = (uint32_t)exe, hi = lo + h->OptionalHeader.SizeOfImage; int i, ok = 1;
    for (i = 0; i < h->FileHeader.NumberOfSections; i++)
        if (!strncmp((char *)sec[i].Name, ".text", 8)) { g_text_lo = lo + sec[i].VirtualAddress; g_text_hi = g_text_lo + sec[i].Misc.VirtualSize; }
    if (!g_text_lo) return 0;
    for (i = 0; i < S_COUNT; i++) {
        g_addr[i] = sig_find(&g_sigs[i]);
        if (g_addr[i] < lo || g_addr[i] >= hi) ok = 0;
        glog("sig %-9s %08x", g_sigs[i].name, g_addr[i]);
    }
    return ok;
}

uint8_t *read_file(const char *name, DWORD *n)
{
    char p[MAX_PATH]; HANDLE h; uint8_t *b; DWORD k = 0;
    _snprintf(p, sizeof p, "%s%s", g_dir, name); p[MAX_PATH - 1] = 0;
    h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    *n = GetFileSize(h, 0); b = (uint8_t *)malloc(*n + 4);
    if (b && (!ReadFile(h, b, *n, &k, 0) || k != *n)) { free(b); b = 0; }
    CloseHandle(h);
    if (b) memset(b + *n, 0, 4);
    return b;
}

/* ---- 訳文 ---- 
 * 全角 1 字は 2 バイト: 上位 0x80-0xC6、下位 0x80-0xFD（ゲームの記号 0xFE 0xFF 0x40 と重ならない） */
#define LEAD(c) ((uint8_t)(c) >= 0x80 && (uint8_t)(c) <= 0xc6)
#define ISJP(s) (LEAD((s)[0]) && (uint8_t)(s)[1] >= 0x80 && (uint8_t)(s)[1] <= 0xfd)
typedef struct { uint32_t h; uint8_t *t; } Ent;
static Ent g_tab[4096]; static int g_nent; static uint8_t *g_font, *g_opening;
static uint8_t *g_saving, *g_loading; static uint32_t g_h_on, g_h_off; static int g_textoff;

static uint32_t hash_n(const uint8_t *s, int n) { uint32_t h = 2166136261u; while (n--) h = (h ^ *s++) * 16777619u; return h; }
static Ent *slot(uint32_t h) { uint32_t i = h & 4095; while (g_tab[i].t && g_tab[i].h != h) i = (i + 1) & 4095; return &g_tab[i]; }

/* UTF-8 の訳（1 行）→ ゲームの文字列。使えない字は「〓」にする */
static uint8_t *encode(char *u)
{
    static wchar_t w[2048]; uint8_t *o, *r; int i, n = MultiByteToWideChar(CP_UTF8, 0, u, -1, w, 2047);
    if (n <= 0) return 0;
    r = o = (uint8_t *)malloc(n * 2 + 2); if (!o) return 0;
    for (i = 0; w[i]; i++) {
        wchar_t c = w[i];
        if (c == '\\' && w[i + 1] == 'n') { *o++ = 0xff; *o++ = 1; i++; continue; }
        if (c == '<') {
            int k = i + 1, v; 
            if (w[k] == 'P' && w[k + 1] == '>') { *o++ = 0xff; *o++ = 3; i = k + 1; continue; }
            while (iswxdigit(w[k])) k++;
            if (w[k] == '>' && k > i + 1 && (k - i - 1) % 2 == 0) {
                if (k - i - 1 > 2) *o++ = 0xff;        /* <042900> = FF 04 29 00 */
                for (i++; i < k; i += 2) { wchar_t t[3]; t[0] = w[i]; t[1] = w[i + 1]; t[2] = 0; v = (int)wcstoul(t, 0, 16); *o++ = (uint8_t)v; }
                continue;                              /* i は '>' を指す */
            }
        }
        if (c < 0x80) { if (c != '@') *o++ = (uint8_t)c; continue; }
        {
            char sj[4]; int row, col, x; BOOL bad = 0;
            if (WideCharToMultiByte(932, 0, &c, 1, sj, 4, "\x81\xac", &bad) != 2) { sj[0] = (char)0x81; sj[1] = (char)0xac; }
            row = (uint8_t)sj[0]; col = (uint8_t)sj[1];
            row = (row < 0xa0 ? row - 0x81 : row - 0xc1) * 2; col -= col >= 0x80 ? 0x41 : 0x40;
            if (col >= 94) { row++; col -= 94; }
            x = row * 94 + col; if (x < 0 || x >= 94 * 94) x = 0;
            *o++ = (uint8_t)(0x80 + x / 126); *o++ = (uint8_t)(0x80 + x % 126);
        }
    }
    *o = 0; return r;
}

static int text_init(void)
{
    DWORD n; char *b, *p, *q, *t;
    g_font = read_file("font.bin", &n); if (!g_font || n != 94 * 94 * 24) return 0;
    b = (char *)read_file("text.txt", &n); if (!b) return 0;
    for (p = b; p && *p; p = q) {
        uint32_t h; Ent *e;
        q = strpbrk(p, "\r\n"); if (q) { *q++ = 0; while (*q == '\r' || *q == '\n') q++; }
        if ((uint8_t)p[0] == 0xef) p += 3;
        if (*p == ';' || !(t = strchr(p, '\t'))) continue;
        *t++ = 0; if (!*t) continue;
        if (*p == 'V') { g_opening = encode(t); continue; }
        h = strtoul(p, 0, 16); e = slot(h);
        if (!e->t && g_nent < 3500 && (e->t = encode(t))) { e->h = h; g_nent++; }
    }
    free(b); glog("text %d", g_nent);
    g_saving = slot(hash_n((const uint8_t *)"Saving '%s'", 11))->t;
    g_loading = slot(hash_n((const uint8_t *)"Loading '%s'", 12))->t;
    g_h_on = hash_n((const uint8_t *)"Text WILL appear on the screen.", 31); g_h_off = hash_n((const uint8_t *)"Text WILL NOT appear on the screen.", 35);
    return g_nent > 0;
}

/* 原文を最後まで数える。en = 最初の画面の行数 */
static int src_len(const uint8_t *s, int *en)
{
    int i = 0, l = 1, pg = 0;
    while (s[i]) {
        if (s[i] == 0xff) { uint8_t c = s[i + 1]; if (!c) { i++; break; } if (c == 1 && !pg) l++; if (c == 3) pg = 1; i += c >= 4 && c <= 7 ? 4 : 2; }
        else i++;
    }
    if (en) *en = l;
    return i;
}

typedef uint8_t *(__cdecl *CONV_t)(uint8_t *); static CONV_t o_conv;
static int g_depth, g_en = 1;
static const uint8_t *lookup(const uint8_t *s, int n)
{
    static uint8_t tmp[256]; const uint8_t *f; const char *q;
    while (n && (s[n - 1] == '@' || s[n - 1] == ' ')) n--;
    if (!n) return 0;
    f = slot(hash_n(s, n))->t; if (f) return f;
    /* 名前を差し込んだ後の文 */
    f = !strncmp((const char *)s, "Saving '", 8) ? g_saving : !strncmp((const char *)s, "Loading '", 9) ? g_loading : 0;
    if (f && s[n - 1] == '\'' && (q = strstr((const char *)f, "%s")) && strlen((const char *)f) + n < sizeof tmp) {
        int k = s[0] == 'S' ? 8 : 9;
        sprintf((char *)tmp, "%.*s%.*s%s", (int)(q - (const char *)f), f, n - 1 - k, s + k, q + 2); return tmp;
    }
    return 0;
}
static uint8_t *__cdecl h_conv(uint8_t *s)
{
    int en, n = src_len(s, &en); const uint8_t *t = lookup(s, n); uint8_t *r;
    if (!g_depth) g_en = en;
    if (n == 31 || n == 35) {                    /* F9 の案内。日本語版は文字を出すのを初めの状態にし、F9 で消したときだけ従う */
        uint32_t h = hash_n(s, n);
        if (h == g_h_on) g_textoff = 0; else if (h == g_h_off) g_textoff = 1;
    }
    g_depth++;
    if (t) { o_conv((uint8_t *)t); r = s + n + 1; } else r = o_conv(s);
    g_depth--;
    return r;
}

/* ---- 描画 ---- */
static uint8_t g_lead; static int g_jpline; static uint8_t g_oldh[16]; static int g_hset, g_ui, g_noedge;
#define JPH 13
static uint8_t **fonts(void) { return (uint8_t **)g_addr[S_V_FONTS]; }
static int has_jp(const uint8_t *s) { for (; *s; s++) { if (*s == 0xff || *s == 0xfe) { if (!*++s) break; continue; } if (ISJP(s)) return 1; } return 0; }

typedef void(__cdecl *PUTC_t)(int); static PUTC_t o_putc;
/* 1 字だけのフォントを作って元の描画に渡す。縁つき（2 ビット）は 14×14、縁なしは 12×12 */
static uint8_t *glyph(int idx, const uint8_t *real)
{
    static uint8_t f[96]; const uint8_t *g = g_font + idx * 24; int two = real[6] >= 2, x, y, k = 0, w = two ? 14 : 12;
#define BIT(xx, yy) ((xx) >= 0 && (xx) < 12 && (yy) >= 0 && (yy) < 12 && (g[(yy) * 2 + ((xx) >> 3)] & (0x80 >> ((xx) & 7))))
    memset(f, 0, sizeof f); memcpy(f, real, 10); f[6] = (uint8_t)(two ? 2 : 1); f[7] = JPH;
    *(uint32_t *)(f + 14) = 12; f[18] = f[19] = (uint8_t)w; f[20] = (uint8_t)(two ? -2 : 0); f[21] = 0;
    for (y = 0; y < w; y++) for (x = 0; x < w; x++) {
        if (two) {
            int v = BIT(x - 1, y - 1) ? 1 : 0, i, j;
            if (!v && !g_noedge) for (j = -1; j < 2 && !v; j++) for (i = -1; i < 2; i++) if (BIT(x - 1 + i, y - 1 + j)) { v = 2; break; }
            f[22 + (k >> 3)] |= v << (6 - (k & 7)); k += 2;
        } else { if (BIT(x, y)) f[22 + (k >> 3)] |= 0x80 >> (k & 7); k++; }
    }
    return f;
}
static void __cdecl h_putc(int c)
{
    uint8_t b = (uint8_t)c; int cs = B8(S_V_CS);
    if (g_lead) {
        uint8_t l = g_lead; g_lead = 0;
        if (b >= 0x80 && b <= 0xfd && cs < 16 && fonts()[cs]) {
            uint8_t *sv = fonts()[cs]; int two = sv[6] >= 2;
            fonts()[cs] = glyph((l - 0x80) * 126 + b - 0x80, sv);
            { int d = two ? 1 + g_noedge : g_ui ? 2 : 0; W16(S_V_Y) -= (int16_t)d; o_putc(1); W16(S_V_Y) += (int16_t)d; }
            fonts()[cs] = sv; return;
        }
    }
    if (g_jpline && LEAD(b)) { g_lead = b; return; }
    if (g_jpline && cs < 16 && fonts()[cs] && g_hset) {      /* 日本語の行の英数字は下端をそろえる */
        int d = 10 - g_oldh[cs] - (g_ui && g_oldh[cs] < 10 ? 2 : 0); if (d < 0) d = 0; if (g_oldh[cs] >= 10) d = 2;
        W16(S_V_Y) += (int16_t)d; o_putc(c); W16(S_V_Y) -= (int16_t)d; return;
    }
    o_putc(c);
}
static void set_height(void)
{
    int i; if (g_hset) return; g_hset = 1;
    for (i = 0; i < 9; i++) if (fonts()[i] && fonts()[i][6] <= 4) { g_oldh[i] = fonts()[i][7]; if (g_oldh[i] < JPH) fonts()[i][7] = JPH; }
}
static void reset_height(void)
{
    int i; if (!g_hset) return; g_hset = 0;
    for (i = 0; i < 9; i++) if (fonts()[i] && fonts()[i][6] <= 4 && g_oldh[i]) { fonts()[i][7] = g_oldh[i]; g_oldh[i] = 0; }
}

static int asc_w(int cs, uint8_t c)
{
    uint8_t *f = fonts()[cs] + 6; uint32_t o = *(uint32_t *)(f + 4 + c * 4);
    return o ? f[o] + (int8_t)f[o + 2] : 0;
}
/* 1 行の幅（flag=1 なら FF08 でも止まる） */
static int __cdecl width_c(const uint8_t *s, int pos, int flag)
{
    int w = 1, cs = B8(S_V_CS); const uint8_t *p;
    if (cs >= 16 || !fonts()[cs]) return -1;
    if (!has_jp(s)) return -1;
    for (p = s + (int16_t)pos; *p; p++) {
        if (*p == 0x0d) break;
        if (*p == '@') continue;
        if (*p == 0xff || *p == 0xfe) { p++; if (!*p || *p == 1 || *p == 2 || *p == 3 || (*p == 8 && flag == 1)) break; continue; }
        if (ISJP(p)) { w += 12; p++; continue; }
        w += asc_w(cs, *p);
    }
    return w;
}
static void *o_width;
static __declspec(naked) void h_width(void)          /* edi=文字列 dx=位置 [esp+4]=flag、ax に返す */
{
    __asm {
        push edx
        mov eax, [esp + 8]
        movzx eax, ax
        push eax
        push edx
        push edi
        call width_c
        add esp, 12
        pop edx
        cmp eax, -1
        je org
        ret
    org:
        jmp dword ptr [o_width]
    }
}

/* 折り返し: 行数は最少、長さはなるべくそろえ、句読点の後を優先する。行頭禁則・行末禁則あり */
static int cp(const uint8_t *s) { return ISJP(s) ? (s[0] - 0x80) * 126 + s[1] - 0x80 : -1; }
#define KU(r, t) (((r) - 1) * 94 + (t) - 1)
static int no_head(int c)
{
    int r = c / 94 + 1, t = c % 94 + 1;
    if (r == 1) return (t >= 2 && t <= 11) || t == 19 || t == 25 || t == 28 || (t >= 29 && t <= 30) || t == 33 || t == 36 || t == 37 || t == 39 || t == 41 || t == 43 || t == 45 || t == 47 || t == 49 || t == 51 || t == 53 || t == 55 || t == 57 || t == 59;
    if (r == 4) return t == 1 || t == 3 || t == 5 || t == 7 || t == 9 || t == 35 || t == 67 || t == 69 || t == 71 || t == 78;
    if (r == 5) return t == 1 || t == 3 || t == 5 || t == 7 || t == 9 || t == 35 || t == 67 || t == 69 || t == 71 || t == 78 || t == 85 || t == 86;
    return 0;
}
static int no_tail(int c) { int r = c / 94 + 1, t = c % 94 + 1; return r == 1 && (t == 38 || t == 40 || t == 42 || t == 44 || t == 46 || t == 48 || t == 50 || t == 52 || t == 54 || t == 56 || t == 58); }
static int punct(int c) { int r = c / 94 + 1, t = c % 94 + 1; return r == 1 && (t == 2 || t == 3 || t == 9 || t == 10 || t == 36 || t == 1); }
/* 語の途中で折るときの重み（カタカナ語・漢字の熟語・送り仮名） */
static int split_cost(int a, int b)
{
    int ra, rb; if (a < 0 || b < 0) return 0; ra = a / 94 + 1; rb = b / 94 + 1;
    if (ra == 5 && rb == 5) return 9000;
    if (ra >= 16 && rb >= 16) return 5000;
    if (ra >= 16 && rb == 4) return 3500;
    if (ra == 4 && rb == 4) return 1200;
    return 0;
}
#define MAXT 400
typedef struct { uint16_t pos, w; uint8_t len, brk, sp; int c; } Tok;      /* brk: この前で折ってよい */
static int wrap_seg(uint8_t *b, int st, int en, int lim)     /* [st,en) を折り、行数を返す。長さの変化は *b の中で済ませる */
{
    static Tok t[MAXT]; static int sum[MAXT + 1]; static double cost[MAXT + 1]; static int prv[MAXT + 1], cnt[MAXT + 1]; int n = 0, i, j, cs = B8(S_V_CS), cut[64], nc = 0;
    for (i = st; i < en && n < MAXT;) {
        Tok *k = &t[n]; k->pos = (uint16_t)i; k->sp = 0;
        if (b[i] == 0xff || b[i] == 0xfe) { k->len = 2; k->w = 0; k->c = -2; k->brk = 0; }
        else if (ISJP(b + i)) { k->len = 2; k->w = 12; k->c = cp(b + i); k->sp = k->c == 0; k->brk = n > 0 && !no_head(k->c) && !k->sp && !(t[n - 1].c >= 0 && no_tail(t[n - 1].c)) && t[n - 1].c != -2; }
        else { k->len = 1; k->w = (uint16_t)asc_w(cs, b[i]); k->c = -1; k->sp = b[i] == ' '; k->brk = n > 0 && !k->sp && (t[n - 1].sp || (t[n - 1].c >= 0 && !no_tail(t[n - 1].c))) && b[i] != ')' && b[i] != ',' && b[i] != '.' && b[i] != '?' && b[i] != '!' && b[i] != '%'; }
        i += k->len; n++;
    }
    for (i = 0, sum[0] = 0; i < n; i++) sum[i + 1] = sum[i] + t[i].w;
    if (sum[n] <= lim || n >= MAXT) return 1;
    for (cnt[0] = 0, cost[0] = 0, i = 1; i <= n; i++) {
        cnt[i] = 9999; cost[i] = 1e18; prv[i] = -1;
        if (i < n && !t[i].brk) continue;
        for (j = i - 1; j >= 0; j--) {
            int e = i, w; double c;
            if (j && !t[j].brk) continue;
            if (cnt[j] == 9999) continue;
            while (e > j && t[e - 1].sp) e--;
            w = sum[e] - sum[j]; if (w > lim) break;
            c = cost[j] + (double)(lim - w) * (lim - w);
            if (i < n && t[i - 1].c >= 0 && punct(t[i - 1].c)) c -= 6000;
            if (i < n) c += split_cost(t[i - 1].c, t[i].c);
            if (cnt[j] + 1 < cnt[i] || (cnt[j] + 1 == cnt[i] && c < cost[i])) { cnt[i] = cnt[j] + 1; cost[i] = c; prv[i] = j; }
        }
    }
    if (cnt[n] == 9999) return 1;
    for (i = prv[n]; i > 0 && nc < 64; i = prv[i]) cut[nc++] = i;
    for (i = 0; i < nc; i++) {                                /* 後ろから順に入れる */
        int a = cut[i], p = t[a].pos, q = p, l; while (a > 0 && t[a - 1].sp) { a--; q = t[a].pos; }
        l = (int)strlen((char *)b + p) + 1; memmove(b + q + 1, b + p, l); b[q] = 0x0d;
    }
    return nc + 1;
}
typedef void(__cdecl *WRAP_t)(int); static WRAP_t o_wrap;
static void __cdecl h_wrap(int width)
{
    uint8_t *b = (uint8_t *)g_addr[S_V_BUF]; int p, st, lines = 0, lim = (int16_t)width, vs = W16(S_V_VS) & 7, bot, top, y;
    if (!has_jp(b)) { o_wrap(width); return; }
    { int c = B8(S_V_CENTER) != 0; if (lim > 298) lim = 298; if (lim < (c ? 220 : 120)) lim = c ? 220 : 120; lim -= 2; }
    for (p = st = W16(S_V_POS);; ) {
        uint8_t c = b[p];
        if (!c || c == 0x0d || (c == 0xff && (b[p + 1] == 1 || b[p + 1] == 2 || b[p + 1] == 3))) {
            int before = (int)strlen((char *)b + p); lines += wrap_seg(b, st, p, lim); p = (int)strlen((char *)b) - before;
            if (!c || (c == 0xff && b[p + 1] != 1)) break;
            p += c == 0x0d ? 1 : 2; st = p; continue;
        }
        p += c == 0xff || c == 0xfe || ISJP(b + p) ? 2 : 1;
    }
    /* 下端を英語のときに合わせて上へ伸ばす。画面の外へは出さない */
    y = W16(S_V_TY);
    { int i; for (i = 0; i < 4; i++) { int t = *(int16_t *)(g_addr[S_V_VTOP] + i * 0x5e), h = *(int16_t *)(g_addr[S_V_VH] + i * 0x5e); if (h > 0 && y >= t && y < t + h) { vs = i; break; } } }
    y -= lines * JPH + 1 - g_en * 10;
    top = *(int16_t *)(g_addr[S_V_VTOP] + vs * 0x5e); bot = top + *(int16_t *)(g_addr[S_V_VH] + vs * 0x5e);
    if (y + lines * JPH + 1 > bot) y = bot - lines * JPH - 1;
    if (y < top + 1) y = top + 1;
    W16(S_V_TY) = (int16_t)y;
    if (B8(S_V_CENTER)) {                                     /* 中央ぞろえの文が画面の左右からはみ出さないように寄せる */
        int m = 0, x = (int16_t)W16(S_V_TALKX), o = x;
        for (p = W16(S_V_POS);;) {
            int w = width_c(b, p, 0); if (w > m) m = w;
            while (b[p] && b[p] != 0x0d && !(b[p] == 0xff && b[p + 1] >= 1 && b[p + 1] <= 3)) p += b[p] == 0xff || b[p] == 0xfe || ISJP(b + p) ? 2 : 1;
            if (!b[p] || (b[p] == 0xff && b[p + 1] != 1)) break;
            p += b[p] == 0x0d ? 1 : 2;
        }
        m = m / 2 + 3; if (x > 319 - m) x = 319 - m; if (x < m) x = m;
        if (x != o) { W16(S_V_TALKX) = (int16_t)x; W16(S_V_TX) = (int16_t)x; }
    }
}

typedef void(__cdecl *TALK_t)(void); static TALK_t o_talk;
static void __cdecl h_talk(void)
{
    if (!g_textoff && W16(S_V_NOTEXT)) W16(S_V_NOTEXT) = 0;
    if (B8(S_V_STATE) == 0) { o_talk(); return; }
    g_lead = 0; g_jpline = has_jp((uint8_t *)g_addr[S_V_BUF]);
    if (g_jpline) set_height();
    o_talk();
    reset_height(); g_jpline = 0; g_lead = 0;
}
typedef void(__cdecl *DRAWS_t)(int); static DRAWS_t o_draws;
static void __cdecl h_draws(int f)
{
    const uint8_t *s = P32(S_V_SRC); int sv = g_jpline, hs = g_hset; uint8_t t[4]; (void)t;
    g_lead = 0; g_jpline = 1;                       /* 文はこの中で展開されるので、日本語かどうかは字で見る */
    { int n = s ? src_len(s, 0) : 0; const uint8_t *q = s ? lookup(s, n) : 0; if ((q && has_jp(q)) || (s && has_jp(s)) || (s && s[0] == 0xff && s[1] >= 4 && s[1] <= 7)) { if (!hs) set_height(); } }
    /* 難易度のボタンは枠が低いので、縁をつけずに枠の中に収める */
    g_noedge = s && (!strcmp((const char *)s, "PRACTICE") || !strcmp((const char *)s, "STANDARD") || !strcmp((const char *)s, "EXPERT"));
    g_ui = 1; o_draws(f); g_ui = g_noedge = 0;
    if (!hs) reset_height();
    g_jpline = sv; g_lead = 0;
}
typedef void(__cdecl *SAY_t)(void); static SAY_t o_say;

void say_bytes(const uint8_t *s, int x, int y)
{
    uint8_t *sv = P32(S_V_SRC); W16(S_V_TALKX) = (int16_t)x; W16(S_V_TALKY) = (int16_t)y;
    P32(S_V_SRC) = (uint8_t *)s; ((SAY_t)g_addr[S_SAY])(); P32(S_V_SRC) = sv;
}
/* 冒頭の語り: 元のゲームは声だけで文字がないので、字幕を足す */
static void __cdecl voice_c(int off, int len)
{
    glog("voice %d %d", off & 0xffff, len & 0xffff);
    if ((off & 0xffff) == 3049 && (len & 0xffff) == 44 && g_opening) { uint8_t *sv = P32(S_V_SRC); P32(S_V_SRC) = g_opening; ((SAY_t)g_addr[S_SAY])(); P32(S_V_SRC) = sv; }
}
static void *o_voice;
static __declspec(naked) void h_voice(void)          /* edx=長さ [esp+4]=位置 */
{
    __asm {
        push edx
        push dword ptr [esp + 8]
        call dword ptr [o_voice]
        add esp, 4
        pop edx
        push edx
        push dword ptr [esp + 8]
        call voice_c
        add esp, 8
        ret
    }
}

/* ---- Windows のメニューとメッセージ ---- */
static const struct { const char *en; const wchar_t *jp; } UI[] = {
    { "Toggle Full Screen\tAlt+Enter", L"全画面表示の切り替え\tAlt+Enter" },
    { "Graphics Smoothing\tAlt+S", L"画像をなめらかにする\tAlt+S" },
    { "Correct Aspect Ratio", L"縦横比を補正する" },
    { "Never Switch Resolutions", L"解像度を切り替えない" },
    { "About Loom...", L"Loom について..." },
    { "About Loom", L"Loom について" },
    { "Video Quality Warning.", L"画質についての注意" },
    { "When running in a window,", L"ウインドウ表示で遊ぶときは、画面の色数を 16 ビット以上にすることをおすすめします。それより少ないと、色が正しく表示されません。" },
    { "Sorry, Loom requires a Pentium", L"Loom を動かすには、Pentium 以上のプロセッサが必要です。" },
    { "Loom\nCopyright", L"Loom\nCopyright © 1990-2009, LucasArts Entertainment Company\nAll Rights Reserved\n\nWindows 版更新: Aaron Giles　制作: Dan Petit\n2009 年更新: Matthew Bishop、Tom Drake、Eric Johnston\n特別協力: Aric Wilmunder" },
};
static const wchar_t *ui(const char *s)
{
    int i; if (!s) return 0;
    for (i = 0; i < (int)(sizeof UI / sizeof *UI); i++) { size_t k = strlen(UI[i].en); if (!strncmp(s, UI[i].en, k) && (i >= 7 || !s[k])) return UI[i].jp; }
    return 0;
}
static BOOL(WINAPI *o_am)(HMENU, UINT, UINT_PTR, LPCSTR);
static BOOL WINAPI h_am(HMENU m, UINT f, UINT_PTR id, LPCSTR s)
{
    const wchar_t *w = !(f & (MF_BITMAP | MF_OWNERDRAW | MF_SEPARATOR)) ? ui(s) : 0;
    return w ? AppendMenuW(m, f, id, w) : o_am(m, f, id, s);
}
static int(WINAPI *o_mb)(HWND, LPCSTR, LPCSTR, UINT);
static int WINAPI h_mb(HWND h, LPCSTR t, LPCSTR c, UINT f)
{
    const wchar_t *a = ui(t), *b = ui(c); wchar_t w[1200], v[200];
    if (!a && !b) return o_mb(h, t, c, f);
    if (!a) { w[0] = 0; if (t) MultiByteToWideChar(1252, 0, t, -1, w, 1200); w[1199] = 0; a = w; }
    if (!b) { v[0] = 0; if (c) MultiByteToWideChar(1252, 0, c, -1, v, 200); v[199] = 0; b = v; }
    return MessageBoxW(h, a, b, f);
}

/* ---- 組み込み: 本体の暗号が解けた後（窓を作るとき）に行う ---- */
static int hk(int s, void *fn, void **old) { return MH_CreateHook((void *)g_addr[s], fn, old) == MH_OK; }
static void install(void)
{
    static int done; int ok; if (done) return; done = 1;
    if (!resolve()) { glog("resolve failed"); return; }
    if (!text_init()) { glog("text failed"); return; }
    if (MH_Initialize() != MH_OK) return;
    ok = hk(S_CONV, h_conv, (void **)&o_conv) && hk(S_WIDTH, h_width, &o_width) && hk(S_WRAP, h_wrap, (void **)&o_wrap)
        && hk(S_PUTC, h_putc, (void **)&o_putc) && hk(S_DRAWS, h_draws, (void **)&o_draws) && hk(S_TALK, h_talk, (void **)&o_talk)
        && hk(S_VOICE, h_voice, &o_voice);
    if (ok) ok = MH_EnableHook(MH_ALL_HOOKS) == MH_OK; else MH_Uninitialize();
    glog("hooks %d", ok);
}
static HWND(WINAPI *o_cw)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static HWND WINAPI h_cw(DWORD ex, LPCSTR c, LPCSTR t, DWORD st, int x, int y, int w, int h, HWND p, HMENU m, HINSTANCE i, LPVOID l)
{
    install();
    return o_cw(ex, c, t, st, x, y, w, h, p, m, i, l);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r)
{
    if (why == DLL_PROCESS_ATTACH) {
        char *p; HMODULE exe = GetModuleHandleA(0);
        DisableThreadLibraryCalls(h); proxy_init();
        GetModuleFileNameA(h, g_dir, MAX_PATH - 16); p = strrchr(g_dir, '\\'); if (p) strcpy(p + 1, "LOOM_JP\\");
        if (iat_hook(exe, "USER32.dll", "CreateWindowExA", h_cw, (void **)&o_cw)) {
            iat_hook(exe, "USER32.dll", "AppendMenuA", h_am, (void **)&o_am);
            iat_hook(exe, "USER32.dll", "MessageBoxA", h_mb, (void **)&o_mb);
        }
    }
    return TRUE;
}
