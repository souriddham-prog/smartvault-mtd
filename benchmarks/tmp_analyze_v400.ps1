$b = [System.IO.File]::ReadAllBytes('benchmarks/fixtures/v400_single_header.bin')
$d = [System.IO.File]::ReadAllBytes('benchmarks/fixtures/v400_dual_header.bin')
echo "len single=$($b.Length) dual=$($d.Length)"
if($b -eq $d){ echo "single==dual: true" } else { echo "single==dual: false" }
for($off=0;$off -lt 64;$off++){ echo ("off {0} single=0x{1:X2} dual=0x{2:X2}" -f $off,$b[$off],$d[$off]) }
function first-nonzero-after($arr,$start){ for($i=$start;$i -lt $arr.Length;$i++){ if($arr[$i]-ne 0){ return $i } } return -1 }
echo ("single first nz after 16: {0}" -f (first-nonzero-after $b 16))
echo ("dual first nz after 16: {0}" -f (first-nonzero-after $d 16))
function last-nonzero($arr){ for($i=$arr.Length-1;$i -ge 0;$i--){ if($arr[$i]-ne 0){ return $i } } return -1 }
echo ("single last nz: {0}" -f (last-nonzero $b))
echo ("dual last nz: {0}" -f (last-nonzero $d))
echo ("single cc BE32@8: {0}" -f (($b[8] -shl 24) -bor ($b[9] -shl 16) -bor ($b[10] -shl 8) -bor $b[11]))
echo ("dual cc BE32@8: {0}" -f (($d[8] -shl 24) -bor ($d[9] -shl 16) -bor ($d[10] -shl 8) -bor $d[11]))
# scan for envelope-like non-zero blocks between 64 and 1024
echo "--- single nonzero runs 64..2048 ---"
$runStart=-1
for($i=64;$i -lt 2048;$i++){
  if($b[$i]-ne 0 -and $runStart -eq -1){ $runStart=$i }
  if($b[$i]-eq 0 -and $runStart -ne -1){ echo ("run 0x{0:X4}-0x{1:X4} len {2}" -f $runStart,($i-1),($i-$runStart)); $runStart=-1 }
}
if($runStart -ne -1){ echo ("run 0x{0:X4}-end" -f $runStart) }
