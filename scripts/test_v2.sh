#!/bin/sh

password=secret123
base=tmp/v2_test
ciphers="salsa20
         chacha20
         aes256
         aes256_chacha20
         aes256_salsa20
         chacha20_aes256
         salsa20_aes256"

rm -rf "$base"
mkdir -p "$base"

fail() {
    echo "FAIL: $1"
    exit 1
}

flip_byte() {
    V2_OFFSET=$2 perl -0777 -i -pe \
        'my $o = $ENV{V2_OFFSET}; substr($_, $o, 1) = chr(ord(substr($_, $o, 1)) ^ 1);' \
        "$1"
}

# Create inputs. The last file is not a multiple of the 4096-byte block size.
dd if=/dev/urandom of="$base/f1" bs=1 count=1 2>/dev/null
dd if=/dev/urandom of="$base/f1000" bs=1000 count=1 2>/dev/null
dd if=/dev/urandom of="$base/f10k" bs=1024 count=10 2>/dev/null
dd if=/dev/urandom of="$base/f1m" bs=1024 count=1024 2>/dev/null
printf 'B' >> "$base/f1m"

for infile in "$base/f1" "$base/f1000" "$base/f10k" "$base/f1m"
do
    for cipher in $ciphers
    do
        enc="$infile.$cipher.vse"
        dec="$infile.$cipher.dec"

        ./vsencrypt -e -c "$cipher" -i "$infile" -o "$enc" -f -p "$password" ||
            fail "encrypt $infile with $cipher"
        ./vsencrypt -d -i "$enc" -o "$dec" -f -p "$password" ||
            fail "decrypt $infile with $cipher"
        cmp -s "$infile" "$dec" || fail "round-trip mismatch for $infile with $cipher"
        rm -f "$dec"
    done
done

# Tamper tests. Version 2 authenticates the full header and the ciphertext.
src="$base/f1000"
enc="$base/tamper.vse"
./vsencrypt -e -c chacha20 -i "$src" -o "$enc" -f -p "$password" ||
    fail "encrypt tamper base"

cp "$enc" "$base/t_cipher.vse"
flip_byte "$base/t_cipher.vse" 1
./vsencrypt -d -i "$base/t_cipher.vse" -o "$base/o1" -f -p "$password" 2>/dev/null
[ $? -ne 0 ] || fail "tampered cipher byte was accepted"

cp "$enc" "$base/t_tag.vse"
flip_byte "$base/t_tag.vse" 80
./vsencrypt -d -i "$base/t_tag.vse" -o "$base/o2" -f -p "$password" 2>/dev/null
[ $? -ne 0 ] || fail "tampered tag was accepted"

cp "$enc" "$base/t_ct.vse"
flip_byte "$base/t_ct.vse" 112
./vsencrypt -d -i "$base/t_ct.vse" -o "$base/o3" -f -p "$password" 2>/dev/null
[ $? -ne 0 ] || fail "tampered ciphertext was accepted"

./vsencrypt -d -i "$enc" -o "$base/o4" -f -p wrongpassword 2>/dev/null
[ $? -ne 0 ] || fail "wrong password was accepted"

# The other header fields are authenticated by the tag.
for offset in 0 2 3 4 8 12 16 48
do
    cp "$enc" "$base/t_$offset.vse"
    flip_byte "$base/t_$offset.vse" "$offset"
    ./vsencrypt -d -i "$base/t_$offset.vse" -o "$base/o_$offset" -f -p "$password" 2>/dev/null
    [ $? -ne 0 ] || fail "tampered header byte at offset $offset was accepted"
done

# Truncated files must fail.
head -c 111 "$enc" > "$base/trunc_header.vse"
./vsencrypt -d -i "$base/trunc_header.vse" -o "$base/o_th" -f -p "$password" 2>/dev/null
[ $? -ne 0 ] || fail "truncated header was accepted"

head -c 112 "$enc" > "$base/trunc_ct.vse"
./vsencrypt -d -i "$base/trunc_ct.vse" -o "$base/o_tc" -f -p "$password" 2>/dev/null
[ $? -ne 0 ] || fail "truncated ciphertext was accepted"

# Empty file round-trip.
: > "$base/empty"
./vsencrypt -e -c chacha20 -i "$base/empty" -o "$base/empty.vse" -f -p "$password" ||
    fail "encrypt empty file"
./vsencrypt -d -i "$base/empty.vse" -o "$base/empty.dec" -f -p "$password" ||
    fail "decrypt empty file"
cmp -s "$base/empty" "$base/empty.dec" || fail "empty file round-trip mismatch"

# Version 1 files must still decrypt.
if [ -f testfiles/1kv1.salsa20.vse ]
then
    ./vsencrypt -d -i testfiles/1kv1.salsa20.vse -o "$base/v1.dec" -f -p "$password" ||
        fail "version 1 decryption"
    cmp -s testfiles/1kv1 "$base/v1.dec" || fail "version 1 plaintext mismatch"
fi

# Version 1 files with an empty password must still decrypt.
if [ -f testfiles/1kv1.empty_password.v1 ]
then
    ./vsencrypt -d -i testfiles/1kv1.empty_password.v1 -o "$base/v1empty.dec" -f -p "" ||
        fail "version 1 empty-password decryption"
    cmp -s testfiles/1kv1 "$base/v1empty.dec" || fail "version 1 empty-password plaintext mismatch"
fi

echo "=== All version 2 tests passed ==="
