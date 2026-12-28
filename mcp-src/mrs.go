package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"net/netip"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// mihomo MRS (binary rule-set) reader for match_rule (mcp10).
//
// Format verified against mihomo source (rules/provider/
// mrs_reader.go, mrs_converter.go; component/trie/domain_set_bin.go;
// component/cidr/ipcidr_set_bin.go) and official meta-rules-dat
// samples: the whole file is one zstd stream containing
//   header  "MRS\x01" | behavior byte (0=domain, 1=ipcidr,
//           2=classical) | count int64 BE | extra length int64 BE
//           | extra bytes
//   payload version byte 1, then for domain a succinct trie
//           (leaves bitmap, labelBitmap, labels) over reversed keys,
//           for ipcidr a list of [from,to] 16-byte address ranges.
// Domain keys enumerate as exact patterns, ".suffix" (subdomain
// only) and "*.wildcard" (single label); "+.suffix" in the source
// is stored as the exact+suffix pair. Only domain/ipcidr exist in
// practice; classical+mrs is not supported by mihomo.

const mrsMaxDecompressed = 32 << 20

var mrsMagic = [4]byte{'M', 'R', 'S', 1}

func parseMrsEntries(data []byte, behavior string) ([]string, error) {
	var wantBehavior byte
	switch behavior {
	case "domain":
		wantBehavior = 0
	case "ipcidr":
		wantBehavior = 1
	case "classical", "":
		return nil, fmt.Errorf("format=mrs 不支持 behavior=%s (官方仅 domain/ipcidr)", behavior)
	default:
		return nil, fmt.Errorf("format=mrs behavior=%s 不支持", behavior)
	}
	zr, err := zstd.NewReader(bytes.NewReader(data),
		zstd.WithDecoderMaxMemory(mrsMaxDecompressed))
	if err != nil {
		return nil, fmt.Errorf("mrs zstd 解压初始化失败: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, mrsMaxDecompressed+1))
	if err != nil {
		return nil, fmt.Errorf("mrs zstd 解压失败 (文件损坏?): %w", err)
	}
	if len(raw) > mrsMaxDecompressed {
		return nil, fmt.Errorf("mrs 解压后超过 %d 字节上限, 跳过本地求值", mrsMaxDecompressed)
	}
	r := &binReader{b: raw}
	header, err := r.bytes(4)
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	if !bytes.Equal(header, mrsMagic[:]) {
		return nil, fmt.Errorf("mrs magic 不符 (%q), 不是 MRSv1 文件", header)
	}
	behaviorByte, err := r.byte()
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	if behaviorByte != wantBehavior {
		return nil, fmt.Errorf("mrs behavior 字节 %d 与配置 behavior=%s 不符", behaviorByte, behavior)
	}
	count, err := r.int64()
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	if count < 0 || count > ruleSetMaxEntries {
		return nil, fmt.Errorf("mrs 条目数 %d 超过上限 %d, 跳过本地求值", count, ruleSetMaxEntries)
	}
	extraLen, err := r.int64()
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	if extraLen < 0 || extraLen > int64(r.remaining()) {
		return nil, fmt.Errorf("mrs extra 长度 %d 无效", extraLen)
	}
	if _, err := r.bytes(int(extraLen)); err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	version, err := r.byte()
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	if version != 1 {
		return nil, fmt.Errorf("mrs payload 版本 %d 不支持 (仅 v1)", version)
	}
	switch behavior {
	case "domain":
		return readMrsDomainEntries(r)
	default:
		return readMrsIPCIDREntries(r)
	}
}

type binReader struct {
	b   []byte
	off int
}

func (r *binReader) remaining() int { return len(r.b) - r.off }

func (r *binReader) bytes(n int) ([]byte, error) {
	if n < 0 || r.remaining() < n {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *binReader) byte() (byte, error) {
	b, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *binReader) int64() (int64, error) {
	b, err := r.bytes(8)
	if err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint64(b)), nil
}

func (r *binReader) uint64s() ([]uint64, error) {
	length, err := r.int64()
	if err != nil {
		return nil, err
	}
	if length < 1 || length > int64(r.remaining())/8 {
		return nil, fmt.Errorf("bitmap 长度 %d 无效", length)
	}
	out := make([]uint64, length)
	for i := range out {
		b, err := r.bytes(8)
		if err != nil {
			return nil, err
		}
		out[i] = binary.BigEndian.Uint64(b)
	}
	return out, nil
}

// --- domain succinct trie ---

type mrsDomainSet struct {
	leaves, labelBitmap []uint64
	labels              []byte
	ranks               []int // popcount prefix per word, len = words+1
}

func readMrsDomainEntries(r *binReader) ([]string, error) {
	leaves, err := r.uint64s()
	if err != nil {
		return nil, fmt.Errorf("mrs domain leaves: %w", err)
	}
	labelBitmap, err := r.uint64s()
	if err != nil {
		return nil, fmt.Errorf("mrs domain labelBitmap: %w", err)
	}
	labelsLen, err := r.int64()
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	if labelsLen < 1 || labelsLen > int64(r.remaining()) {
		return nil, fmt.Errorf("mrs domain labels 长度 %d 无效", labelsLen)
	}
	labels, err := r.bytes(int(labelsLen))
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	ds := &mrsDomainSet{leaves: leaves, labelBitmap: labelBitmap, labels: labels}
	ds.ranks = make([]int, len(labelBitmap)+1)
	for i, w := range labelBitmap {
		ds.ranks[i+1] = ds.ranks[i] + bits.OnesCount64(w)
	}
	var entries []string
	var walk func(nodeID, bmIdx int, key []byte) error
	walk = func(nodeID, bmIdx int, key []byte) error {
		if len(entries) > 2*ruleSetMaxEntries {
			return fmt.Errorf("mrs domain 条目超过上限 %d", ruleSetMaxEntries)
		}
		if ds.getBit(ds.leaves, nodeID) != 0 {
			// Internal key is reversed; trailing '+' marks a
			// suffix-only pattern, which becomes a leading '.'
			// after reversal (same as mihomo Foreach).
			k := strings.TrimSuffix(string(key), "+")
			entries = append(entries, reverseRunes(k))
		}
		for {
			if bmIdx >= len(ds.labelBitmap)*64 {
				return fmt.Errorf("mrs domain trie 结构损坏 (bitmap 越界)")
			}
			if ds.getBit(ds.labelBitmap, bmIdx) != 0 {
				return nil
			}
			labelIdx := bmIdx - nodeID
			if labelIdx < 0 || labelIdx >= len(ds.labels) {
				return fmt.Errorf("mrs domain trie 结构损坏 (label 越界)")
			}
			nextNodeID := bmIdx - nodeID + 1
			nextBmIdx := ds.selectIthOne(nextNodeID-1) + 1
			if err := walk(nextNodeID, nextBmIdx, append(key, ds.labels[labelIdx])); err != nil {
				return err
			}
			bmIdx++
		}
	}
	if err := walk(0, 0, nil); err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("mrs domain 无有效条目")
	}
	// "+.suffix" is stored as the exact+suffix pair, so enumeration
	// can exceed the header count; compact pairs back to "+." form
	// (same as mihomo DumpMrs) so the entry cap tracks source rules.
	set := make(map[string]bool, len(entries))
	for _, e := range entries {
		set[e] = true
	}
	compacted := entries[:0]
	for _, e := range entries {
		if strings.HasPrefix(e, ".") && set[e[1:]] {
			continue // covered by the "+." entry emitted below
		}
		if !strings.HasPrefix(e, ".") && !strings.HasPrefix(e, "*.") && set["."+e] {
			compacted = append(compacted, "+."+e)
			continue
		}
		compacted = append(compacted, e)
	}
	return compacted, nil
}

func (ds *mrsDomainSet) getBit(bm []uint64, i int) uint64 {
	if i < 0 || i>>6 >= len(bm) {
		return 0
	}
	return bm[i>>6] & (1 << uint(i&63))
}

// selectIthOne returns the bit index of the i-th (0-based) set bit
// in labelBitmap, or -1 if there is none.
func (ds *mrsDomainSet) selectIthOne(i int) int {
	if i < 0 || i >= ds.ranks[len(ds.ranks)-1] {
		return -1
	}
	// Binary search the word containing the i-th set bit.
	lo, hi := 0, len(ds.labelBitmap)-1
	for lo < hi {
		mid := (lo + hi) / 2
		if ds.ranks[mid+1] <= i {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	word := ds.labelBitmap[lo]
	skip := i - ds.ranks[lo]
	for skip > 0 {
		word &= word - 1
		skip--
	}
	return lo*64 + bits.TrailingZeros64(word)
}

func reverseRunes(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

// --- ipcidr ranges ---

func readMrsIPCIDREntries(r *binReader) ([]string, error) {
	length, err := r.int64()
	if err != nil {
		return nil, fmt.Errorf("mrs 文件截断: %w", err)
	}
	if length < 1 || length > int64(r.remaining())/32 {
		return nil, fmt.Errorf("mrs ipcidr range 数 %d 无效", length)
	}
	var entries []string
	for i := int64(0); i < length; i++ {
		fromB, err := r.bytes(16)
		if err != nil {
			return nil, fmt.Errorf("mrs 文件截断: %w", err)
		}
		toB, err := r.bytes(16)
		if err != nil {
			return nil, fmt.Errorf("mrs 文件截断: %w", err)
		}
		from := netip.AddrFrom16([16]byte(fromB)).Unmap()
		to := netip.AddrFrom16([16]byte(toB)).Unmap()
		prefixes, err := rangeToPrefixes(from, to)
		if err != nil {
			return nil, err
		}
		entries = append(entries, prefixes...)
		if len(entries) > ruleSetMaxEntries {
			return nil, fmt.Errorf("mrs ipcidr 条目超过上限 %d", ruleSetMaxEntries)
		}
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("mrs ipcidr 无有效条目")
	}
	return entries, nil
}

// rangeToPrefixes decomposes an inclusive [from,to] range into the
// minimal CIDR prefix list (mihomo stores merged ranges).
func rangeToPrefixes(from, to netip.Addr) ([]string, error) {
	if from.Is4() != to.Is4() {
		return nil, fmt.Errorf("mrs ipcidr range 地址族不一致: %s-%s", from, to)
	}
	bitsLen := 128
	if from.Is4() {
		bitsLen = 32
	}
	fromInt := new(big.Int).SetBytes(from.AsSlice())
	toInt := new(big.Int).SetBytes(to.AsSlice())
	if fromInt.Cmp(toInt) > 0 {
		return nil, fmt.Errorf("mrs ipcidr range 起止倒置: %s-%s", from, to)
	}
	var out []string
	one := big.NewInt(1)
	for fromInt.Cmp(toInt) <= 0 {
		// Largest block aligned at fromInt.
		maxSize := bitsLen
		if fromInt.Sign() != 0 {
			maxSize = int(fromInt.TrailingZeroBits())
			if maxSize > bitsLen {
				maxSize = bitsLen
			}
		}
		// Shrink until the block fits before toInt.
		remaining := new(big.Int).Sub(toInt, fromInt)
		remaining.Add(remaining, one)
		for maxSize > 0 {
			block := new(big.Int).Lsh(one, uint(maxSize))
			if block.Cmp(remaining) <= 0 {
				break
			}
			maxSize--
		}
		addrBytes := make([]byte, bitsLen/8)
		fromInt.FillBytes(addrBytes)
		var addr netip.Addr
		if from.Is4() {
			addr = netip.AddrFrom4([4]byte(addrBytes))
		} else {
			addr = netip.AddrFrom16([16]byte(addrBytes))
		}
		out = append(out, netip.PrefixFrom(addr, bitsLen-maxSize).String())
		fromInt.Add(fromInt, new(big.Int).Lsh(one, uint(maxSize)))
	}
	return out, nil
}
