<div align="center">

# SHA-256 in C

**The hash function behind TLS certificates and Bitcoin, written from scratch in one short C file.**

![Language: C](https://img.shields.io/badge/language-C-A8B9CC?logo=c&logoColor=white)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-2ea44f)
[![Standard: FIPS 180-4](https://img.shields.io/badge/standard-FIPS_180--4-0B5FFF)](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
[![License: MIT](https://img.shields.io/badge/license-MIT-3DA639)](LICENSE)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Check it yourself](#check-it-yourself) · [Use it in your code](#use-it-in-your-code) · [Limits](#limits)

</div>

No crypto library, only the C standard library. The whole algorithm is in [`sha256.c`](sha256.c), short enough to read in one sitting next to the official specification.

## Quick start

```sh
git clone https://github.com/AmirMohammedi/SHA-256.git
cd SHA-256
gcc -O2 sha256.c -o sha256
./sha256 "Hello, World!"
```

```
SHA-256 hash of "Hello, World!":
dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f
```

### One letter changes everything

| Input | SHA-256 |
|---|---|
| `abc` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `abd` | `a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9` |

These two hashes differ in 122 of their 256 bits. That is the avalanche effect: on average, half of the output bits flip, however small the change.

## How it works

```mermaid
flowchart TD
    M["Message, any length"] --> P["Pad to a multiple of 64 bytes"]
    P --> B["Take the next 64-byte block"]
    B --> W["Expand 16 words into 64"]
    W --> R["Run 64 rounds on a to h"]
    R --> S["Add the result to the state"]
    S -->|"more blocks"| B
    S -->|"last block done"| H["256-bit hash"]
```

### 1. Padding

SHA-256 works on blocks of exactly 64 bytes, so the end of the message is always filled out:

```
[ remaining bytes ] [ 0x80 ] [ zeros ] [ message length in bits, 8 bytes, big-endian ]
```

The marker byte and the length need 9 bytes, which gives two cases:

| Bytes left after the full blocks | Final blocks |
|---|---|
| 0 to 55 | 1 |
| 56 to 63 | 2, because the length no longer fits in the first |

An empty message, or one that fills its last block exactly, still gets a padding block. This is an easy case to miss when writing SHA-256 by hand.

### 2. Message schedule

The 16 words of a block become 64, each new one mixed from four earlier ones:

```c
w[i] = sigma1(w[i-2]) + w[i-7] + sigma0(w[i-15]) + w[i-16];
```

### 3. Compression

Eight working variables, `a` to `h`, start as a copy of the current state. Each of the 64 rounds stirs in one schedule word and one constant:

```c
t1 = h + Sigma1(e) + Ch(e, f, g) + k[i] + w[i];
t2 = Sigma0(a) + Maj(a, b, c);
```

Then every variable moves down one place, `e` becomes `d + t1`, and `a` becomes `t1 + t2`.

<details>
<summary><b>What each building block does</b></summary>

<br>

| Name | Definition | Role |
|---|---|---|
| `ROTR(x, n)` | rotate `x` right by `n` bits | Moves bits without losing any |
| `Ch(x, y, z)` | `(x & y) ^ (~x & z)` | **Choose**: each bit of `x` picks from `y` or `z` |
| `Maj(x, y, z)` | `(x & y) ^ (x & z) ^ (y & z)` | **Majority**: the bit that at least two inputs share |
| `Sigma0(x)` | `ROTR 2 ^ ROTR 13 ^ ROTR 22` | Mixes `a` in each round |
| `Sigma1(x)` | `ROTR 6 ^ ROTR 11 ^ ROTR 25` | Mixes `e` in each round |
| `sigma0(x)` | `ROTR 7 ^ ROTR 18 ^ (x >> 3)` | Expands the schedule |
| `sigma1(x)` | `ROTR 17 ^ ROTR 19 ^ (x >> 10)` | Expands the schedule |

The constants are not arbitrary. The 64 values in `k` are the first 32 bits of the fractional parts of the cube roots of the first 64 primes. The 8 starting values come from the square roots of the first 8 primes in the same way.

</details>

### Find it in the code

| Function | What it does |
|---|---|
| [`sha256_transform`](sha256.c#L30) | Message schedule and 64 rounds for one block |
| [`sha256`](sha256.c#L78) | Splits the message, adds the padding, writes the 32-byte hash |
| [`main`](sha256.c#L132) | Hashes the first command-line argument |

## Check it yourself

Known answers, which any correct SHA-256 must give:

```
"" (empty)
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

abc
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq
248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
```

This compares the program with `sha256sum` for every length from 0 to 200 bytes, which covers all the padding cases:

```bash
s=""
for n in $(seq 0 200); do
  mine=$(./sha256 "$s" | tail -n 1)
  real=$(printf '%s' "$s" | sha256sum | cut -d ' ' -f 1)
  [ "$mine" = "$real" ] || echo "Mismatch at $n bytes"
  s="${s}a"
done
echo "Done"
```

It should print only `Done`.

## Use it in your code

```c
void sha256(const uint8_t *message, size_t len, uint8_t *hash);
```

Copy everything in `sha256.c` except `main` into your project, then:

```c
const char *text = "abc";
uint8_t hash[32];

sha256((const uint8_t *)text, strlen(text), hash);
print_hash(hash);
```

The function takes a length, so it also works on binary data that contains zero bytes.

## Limits

- **For learning, not for production.** It has had no security audit. Use a maintained library such as OpenSSL or libsodium for real systems.
- **Not for passwords.** Plain SHA-256 is too fast for that. Use Argon2 or bcrypt.
- **Text arguments only.** The command does not read files or standard input.
- **Whole message in memory.** There is no streaming interface, and no HMAC.

## References

- [FIPS 180-4, Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), the official specification
- [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234), SHA algorithms with reference C code

## License

[MIT](LICENSE) © Amir Elcharif Mohammedi
