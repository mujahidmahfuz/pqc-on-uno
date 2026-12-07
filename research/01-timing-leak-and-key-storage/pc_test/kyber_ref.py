import hashlib

Q = 3329
QINV = -3327
N = 256
K = 2

zetas = [-1044,-758,-359,-1517,1493,1422,287,202,-171,622,1577,182,962,-1202,-1474,1468,
573,-1325,264,383,-829,1458,-1602,-130,-681,1017,732,608,-1542,411,-205,-1571,
1223,652,-552,1015,-1293,1491,-282,-1544,516,-8,-320,-666,-1618,-1162,126,1469,
-853,-90,-271,830,107,-1421,-247,-951,-398,961,-1508,-725,448,-1065,677,-1275,
-1103,430,555,843,-1251,871,1550,105,422,587,177,-235,-291,-460,1574,1653,
-246,778,1159,-147,-777,1483,-602,1119,-1590,644,-872,349,418,329,-156,-75,
817,1097,603,610,1322,-1285,-1465,384,-1215,-136,1218,-1335,-874,220,-1187,-1659,
-1185,-1530,-1278,794,-1510,-854,-870,478,-108,-308,996,991,958,-1460,1522,1628]

def s16(x):
    x &= 0xFFFF
    if x >= 0x8000: x -= 0x10000
    return x

def mont_red(a):
    t = s16(s16(a) * QINV)
    val = a - t * Q
    return val >> 16  # arithmetic shift (python >> on negative = floor div, matches gcc)

def barr_red(a):
    v = 20159
    t = (v * a + (1 << 25)) >> 26
    return a - t * Q

def fqmul(a, b):
    return mont_red(a * b)

def poly_reduce(r):
    return [barr_red(x) for x in r]

def ntt_fwd(r):
    r = r[:]
    k = 1
    length = 128
    while length >= 2:
        start = 0
        while start < 256:
            zeta = zetas[k]; k += 1
            for j in range(start, start+length):
                t = fqmul(zeta, r[j+length])
                r[j+length] = s16(r[j] - t)
                r[j]        = s16(r[j] + t)
            start += 2*length
        length >>= 1
    return r

def ntt_inv(r):
    r = r[:]
    k = 127
    length = 2
    f = 1441
    while length <= 128:
        start = 0
        while start < 256:
            zeta = zetas[k]; k -= 1
            for j in range(start, start+length):
                t = r[j]
                r[j] = barr_red(t + r[j+length])
                r[j+length] = s16(r[j+length] - t)
                r[j+length] = fqmul(zeta, r[j+length])
            start += 2*length
        length <<= 1
    r = [fqmul(x, f) for x in r]
    return r

def basemul_acc(mp, a, b):
    mp = mp[:]
    for i in range(64):
        z = zetas[64+i]
        t0 = fqmul(a[4*i+1], b[4*i+1]); t0 = fqmul(t0, z)
        t0 = s16(t0 + fqmul(a[4*i], b[4*i]))
        t1 = fqmul(a[4*i], b[4*i+1])
        t1 = s16(t1 + fqmul(a[4*i+1], b[4*i]))
        mp[4*i]   = s16(mp[4*i]   + t0)
        mp[4*i+1] = s16(mp[4*i+1] + t1)

        t0 = fqmul(a[4*i+3], b[4*i+3]); t0 = fqmul(t0, -z)
        t0 = s16(t0 + fqmul(a[4*i+2], b[4*i+2]))
        t1 = fqmul(a[4*i+2], b[4*i+3])
        t1 = s16(t1 + fqmul(a[4*i+3], b[4*i+2]))
        mp[4*i+2] = s16(mp[4*i+2] + t0)
        mp[4*i+3] = s16(mp[4*i+3] + t1)
    return mp

if __name__ == "__main__":
    import random
    random.seed(1)
    orig = [random.randint(-1000,1000) for _ in range(256)]
    r = ntt_fwd(orig)
    r = poly_reduce(r)
    r = ntt_inv(r)
    r = poly_reduce(r)
    bad = 0
    for i in range(256):
        d = (r[i]-orig[i]) % Q
        if d > Q//2: d -= Q
        if d != 0:
            bad += 1
    print("ntt fwd+inv identity mod-q bad count (raw, no domain fix):", bad, "/256 (expected >0 -- invntt_tomont result differs by a scale)")
