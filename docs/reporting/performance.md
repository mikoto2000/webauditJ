# 報告書生成の性能・資源使用量（Java）


## v2.3.2 の CLI 比較

Windows x64 と OpenJDK 25（`-Xmx1g`）で、6,000 行の合成 Apache ログを処理しました。32 個の送信元 IP と 31 種類の商品パスを使い、20 行ごとに機密ファイルへのアクセスを含めています。入力の SHA-256 は `cb78b861896da091b32e36976a7e34b0762eee122a3c1d0e00426001ffce5e92` です。

| 処理 | v2.3.1（秒、各回） | v2.3.2（秒、各回） |
| --- | ---: | ---: |
| 通常解析（JSON 出力） | 2.066、2.443 | 2.207、1.869 |
| レポート一式（両版とも上限 1 GiB） | 8.019、11.982 | 6.875、8.369 |
| レポート一式（出力上限なし） | — | 7.007 |

同じ上限で旧・新・新・旧の順に実行し、CLI 起動から終了までを計りました。容量上限なしは追加の 1 回です。両版で全 6,000 行を解析し、通常解析 JSON は版と実行時刻をそろえると一致しました。レポート一式では出力上限の有無を含め、全 50 個の CSV の SHA-256 と集計・セッション情報が一致しました。

Go 版の約 41 万行の Apache ログによる計測と再現手順は移植元にあります。[通常解析の測定](https://github.com/mikoto2000/webaudit/blob/v2.3.2/docs/performance.md)・[レポート生成の測定](https://github.com/mikoto2000/webaudit/blob/v2.3.2/docs/reporting/performance.md)

コードの実行時間を調べる場合は、Java Flight Recorder で手元のログを使ったプロファイルを採取できます。

```powershell
java '-XX:StartFlightRecording=settings=profile,filename=report.jfr' -jar target/webauditJ.jar access.log --report-dir profile-report --no-progress
jfr summary report.jfr
```

2026-11-24、Windows 11 amd64、JDK 25+36-3489、24論理CPU、各プロセス`-Xmx1g`で実測した。各条件1回を順番に実行した開発機の合成ログ測定であり、中央値や本番保証ではない。JVMは条件ごとに新規起動し、事前の解析ウォームアップなし。デスクトップ上の他プロセスの影響も含む。同時に本作業のテストや別の測定を実行しない。Go版の測定はGoリポジトリの同名文書を参照する。

`tools/ReportBenchmark.java`は16個のIP、32パス、1秒ごとの時刻を用い、混在条件だけ5件ごとに`/.env`への404を含める。通常条件にも統計・探索候補が成立し得る。既存既定設定（maxKeys=4096、maxFindings=2000、evidence=32 MiB）、成果物上限256 MiB。baselineは同一コードの従来Engine.analyze経路で、追加bundle処理を無効にする。入力生成時間は除き、解析から成果物の完成・sampler終了までを計る。post-GC測定は経過時間の外である。

| 条件 | 行数 | 入力bytes | 経過秒 | 行/秒 | 最大サンプルJava heap bytes | 終了後GC時heap bytes | spool bytes | 最終成果物bytes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 従来解析・通常 | 100,000 | 9,412,500 | 44.692 | 2,238 | 349,179,688 | 6,395,584 | 0 | 0 |
| bundle・通常・spool16 MiB | 100,000 | 9,412,500 | 52.436 | 1,907 | 356,217,112 | 9,580,144 | 16,776,670 | 982,925 |
| bundle・20%混在・spool256 MiB | 100,000 | 9,258,750 | 74.387 | 1,344 | 398,033,248 | 65,756,704 | 99,657,502 | 77,747,601 |
| bundle・20%混在・spool16 MiB | 1,000,000 | 92,587,500 | 650.756 | 1,537 | 376,759,592 | 61,863,912 | 16,777,111 | 45,645,373 |

通常10万行のbundleは従来解析より約17.3%長かった。追加I/O・全統計・snapshot・hash・マスク・別紙・HTMLのコストであり、従来の単一出力モードにはこの経路を追加しない。

JMXの使用済みJava heapを10ms間隔で採取した最大値で、未回収garbageも含み、瞬間ピークを取り逃がし得る。終了後に共通reportを生存させてSystem.gc後のheapも記録したが、GC実行の厳密保証やOS RSSではない。CPU時間・native memory・OS全体RSSは測定していない。heap_committed/max_heapの生値もJSONに残す。全観測をRAMに保持せず、設定されたキー・検出事案・証跡と一時シリアライズに依存する。設定を増やせばメモリは増加する。有限のサンプル測定だけで任意入力の性能は保証しない。

混在100万行でもspoolは16,777,111 bytes ≤ 16,777,216 bytesだった。全観測数は1,000,000で、spool打切り後も解析・全アクセス統計を継続した。最終成果物とspoolを加えた保守的ディスク上界は62,422,484 bytes。両最大値が同時にあると仮定した上界で、実測ピークディスクではなく入力も含まない。混在10万行の同上界は177,405,103 bytes。sampled spoolの最大値と最終spoolバイト数も別に記録する。正常終了前にprivate spoolを削除する。異常中断はINCOMPLETE付き出力を未完了の機密資料として扱う。

全条件で全行をパースしたが、既定の集計キー上限に達しcomplete=falseだった。混在条件は保持事案・推奨上限にも達した。16 MiB条件はさらにspoolを打ち切り、全件証跡と不審集計は下限扱いとなる。256 MiB条件は全snapshotを書けたが、解析事案の保持不完全性からevidence_complete=falseを維持した。警告全文は[performance-data.json](performance-data.json)に記録する。完全な全件攻撃分類の測定と混同しない。

測定時のfeatureはPhase6のbuild identityを含む22517bf、ツールはb1fa76c。後の変更は公開sample・テスト・利用文書であり、検出器を変更していない。

再現例（Windows。各条件を同時実行しない）:

```powershell
javac -cp target/webauditJ.jar -d .build/report-benchmark tools/ReportBenchmark.java
java -Xmx1g -cp '.build/report-benchmark;target/webauditJ.jar' io.github.mikoto2000.webaudit.ReportBenchmark 100000 analysis false 16777216
java -Xmx1g -cp '.build/report-benchmark;target/webauditJ.jar' io.github.mikoto2000.webaudit.ReportBenchmark 100000 bundle false 16777216
java -Xmx1g -cp '.build/report-benchmark;target/webauditJ.jar' io.github.mikoto2000.webaudit.ReportBenchmark 100000 bundle true 268435456
java -Xmx1g -cp '.build/report-benchmark;target/webauditJ.jar' io.github.mikoto2000.webaudit.ReportBenchmark 1000000 bundle true 16777216
```

Unixではclasspath区切りを`;`から`:`に変更する。ツールはOSの新規temporary directoryを作成し、自身の作った合成入力と出力だけを含有範囲確認後に削除する。sampler/JMX/file stat自体の負荷も含む。入力hashや資源制限は改変の完全なロックや任意の敵対的入力への時間制限を保証しない。

## CLI の計測

Windows と Python 3.11 以降で、ビルドした JAR とログを指定して実行します。最後の引数は通常解析で `analysis`、レポート一式で `bundle` です。出力先には新規ディレクトリを指定します。

```powershell
python tools/measure-report-cli.py target/webauditJ.jar examples/sample.log measure-java bundle
```

`measurement.json` に入力とJARのSHA-256、経過時間、プロセスのピークメモリ、一時記録の観測最大容量、CSV行数・容量、終了コードとマニフェストの状態を記録します。Kyoushi Scenario 1 の入力再現手順と Go v2.3.0 の実測値は[移植元の計測記録](https://github.com/mikoto2000/webaudit/blob/v2.3.1/docs/reporting/kyoushi-cli-baseline.md)を参照してください。
