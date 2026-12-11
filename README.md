# jusnity-access-control-lab-kufu

株式会社くふうカンパニーが公表した「くふう まちトークβ版」への不正なアクセスに関する3つの公式発表（2026年10月5日の第1報、10月13日の調査結果、10月27日の最終報告）で原因とされた「脆弱性」と「アクセス制御の設定の不備」の構造と、再発防止策に挙がった運用上の論点を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。

- 第1報（2026年10月5日）：[「くふう まちトークβ版」への不正アクセスに関するお知らせとお詫び](https://kufu.co.jp/2026/10/05/kufu-announce/)
- 調査結果（2026年10月13日）：[「くふう まちトークβ版」への不正なアクセスに関する調査結果のご報告](https://kufu.co.jp/2026/10/13/kufu-announce-2/)
- 最終報告（2026年10月27日）：[「くふう まちトークβ版」への不正なアクセスに関する最終報告およびサービス再開のお知らせ](https://kufu.co.jp/2026/10/27/kufu-announce-4/)

解説記事（公式発表の整理・多層対策・AIエージェント修正の実測）：[アクセス制御の設定の不備とは｜くふう まちトークβ版の事例とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/access-control-lab-kufu/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。株式会社くふうカンパニーおよび株式会社くふうカンパニーホールディングスと提携・認定・公式の関係はありません。
> - 公式発表は攻撃手法の詳細とシステム構成を公表していません。脆弱性の種類、設定の不備の中身、使っていた言語・製品・URL設計、修正の中身は推測せず、教材用に創作した最小構成で置き換えています。**実際のシステムを再現したものではありません。**
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報や認証情報を入れないでください。
> - 教材用のデモ資格情報（固定トークン・固定DBパスワード）を含む、意図的に脆弱性のある構成です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワークにつながった端末で`main`ブランチを動かすときは、**Docker Engine 28.0.0以降**を使ってください（28.0.0未満では、`127.0.0.1`に出した公開ポートへ同じL2セグメントの他の端末から届く場合があります。旧版では隔離された演習環境でだけ動かしてください）。`main`では未ログインのGETで会員の属性が返るため、起動中は不審な外部サイトをブラウザで開かないでください。演習を終えたら必ず`docker compose down -v`でコンテナとボリュームを消してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main` | **脆弱性のある構成だけ** ＋`scripts/reproduce.sh` | 不備の再現と、人またはAIエージェントによる多層修正の練習（解答なし） |
| `solution` | **多層修正済みの構成** ＋`scripts/verify_fixed.sh` | 修正後の答え合わせ（`git checkout solution`で確認） |

## 構成図（`main`ブランチ）

```text
[クライアント]
   │ 127.0.0.1:21680（LAB_PORT で変更可）
   ▼
[Nginx gateway :8080] ──(frontend)──▶ [FastAPI api :8000] ──(backend, internal)──▶ [PostgreSQL db]
                                          │
                                          ├ access_rules.json：default_effect = "allow"、/api/staff/* の規則が無い
                                          │   → 未ログインでも全会員の生年月日・性別が返る（設定層）
                                          ├ /api/members/{member_id}/profile：ログインだけ確かめ、本人かを見ない
                                          │   → 他会員のメール・電話・生年月日・性別が返る（コード層）
                                          ├ /api/staff/attributes：属性の行に会員コード・表示名が付く
                                          │   → 公開掲示板やプロフィールと突き合わせて本人に結びつく（データ層）
                                          └ lab_access_events に何も記録しない／lab_revoke_all_sessions() で
                                              失効させたセッションがそのまま使える（運用層）
```

ホストに出すのはgatewayの`127.0.0.1:21680`だけです（`main`・`solution`とも同じ）。DBは`internal: true`のネットワークだけにつながります。apiは通常のネットワーク（frontend）にもつながるため、apiからの外向き通信は止めていません（この教材の範囲外です）。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実際のシステムの推定・特定ではありません） |
|---|---|
| **原因**（最終報告）：「調査の結果、本件は、システムに存在した脆弱性およびアクセス制御の設定の不備を、第三者が悪用したことにより発生したものと判断しております。」攻撃手法の詳細とシステム構成は、二次被害防止を理由に公表されていません。脆弱性の種類と設定の不備の中身も書かれていません | **設定層**：アクセス規則ファイル`app/access_rules.json`が既定で許可（`default_effect: "allow"`）で、後から足した職員用の経路`/api/staff/attributes`・`/api/staff/stats`に規則が無いため、未ログインでも呼べる構成（OWASP A01のdeny by default、A05の設定ミスに当たる型として創作） |
| 同上（脆弱性の種類は非公表） | **コード層（教材用に足した関連対策）**：`/api/members/{member_id}/profile`がログインの有無だけを確かめ、パスの`member_id`が本人かどうかを確かめない構成（CWE-862・CWE-639の型）。**本件の脆弱性がこの型だという意味ではありません** |
| **被害**（調査結果・最終報告）：308名の生年月日・性別が外部から閲覧できる状態にあった。このうち1名はメールアドレスが外部に取得され、生年月日・性別と紐づけられる状態にあった。残る307名は、閲覧できる状態にあった情報からメールアドレスを特定することがシステムの仕組み上できない状態だった（仕組みの中身は書かれていない） | 架空の会員6名（＋職員1名）。**データ層（教材用の仮定）**：`main`では職員用の属性一覧に会員コード・表示名が付き、公開掲示板やプロフィールと突き合わせると本人に結びつく。`solution`では属性一覧を本人の識別子と無関係な仮名キー（`attr_ref`）だけで返す |
| **対応と再発防止策**（最終報告）：再開にあたり「安全確保のため、すべてのお客さまのアカウントを一度ログアウトしております。」実施済みの策は脆弱性の修正とアクセス制御設定の見直し、外部の専門機関による脆弱性診断。今後の取り組みにアクセス権限の点検強化、開発・変更時のセキュリティレビューとテストの強化、不審なアクセスの監視・検知体制の強化 | **運用層**：`main`ではアクセスの記録表`lab_access_events`に何も書かず、全セッション失効の関数`lab_revoke_all_sessions()`で失効させたセッションも使える。`solution`では個人情報やトークンを含めずに許可・拒否を記録し、失効したセッションを401で拒否する。しきい値での通知、外部診断、レビュー体制は実装していない（教材の範囲外） |
| 時系列：2026年10月2日に不審なアクセスを確認して調査を開始、10月5日にサービスを停止して公表、10月13日に原因箇所の修正を完了して調査結果を公表、10月27日にサービスを再開して最終報告を公表 | 経路名・テーブル名・FastAPI・PostgreSQL・Nginxの構成、デモトークン、架空の会員データはすべて創作 |

## 必要環境

- **OS／シェル**：macOS／Linux（Windowsの場合はWSL2）
- **Docker／Docker Compose v2**：Docker Engine 28.0.0以降（`docker version --format '{{.Server.Version}}'`で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数`LAB_PORT`（既定`21680`）で変えられます（`.env`ではなくシェルの環境変数で、Composeとスクリプトの両方に渡してください）。
- スクリプトはready待ちで最大40秒待ち、このラボの識別子（`jusnity-community-board-lab`）が返らなければ終了コード1で止まります。検査が1件でも期待と違えば終了コード1で止まります。

## 演習の手順

### 1.脆弱性のある構成を起動して不備を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

手で試すときは、デモトークン（`tok_demo_member_a`＝会員1、`tok_demo_member_b`＝会員2、`tok_demo_member_c`＝会員3、`tok_demo_staff`＝職員）を使います。

```bash
curl -s http://127.0.0.1:21680/api/staff/attributes
curl -s -H 'Authorization: Bearer tok_demo_member_a' http://127.0.0.1:21680/api/members/2/profile
```

`reproduce.sh`も最後に`lab_revoke_all_sessions()`を実行するため、DBボリューム上のデモトークンは失効済みになります（`main`は`revoked_at`を見ないため直後の手動`curl`は通りますが、手順2で`revoked_at`の検査を足したあとにデモトークンで手動確認するときは、`docker compose down -v`でボリュームを作り直してから`docker compose up -d --build`してください）。

### 2. 4つの層を修正する

1. **設定層**：`app/access_rules.json`を既定で拒否（`default_effect: "deny"`）にし、`/api/staff/attributes`と`/api/staff/stats`を職員（`require: "staff"`）だけに許す規則を足すこと。未ログインは401、一般会員は403で拒否し、公開掲示板（`/api/board`）と本人のプロフィールは今までどおり使えること。
2. **コード層**：`/api/members/{member_id}/profile`で、パスの`member_id`がログイン中の会員本人と一致するときだけ返し、他の会員・存在しないID・`0002`のような表記ゆれは同じ形の403（または404）で拒否すること。
3. **データ層**：`/api/staff/attributes`を、生年月日・性別と仮名キー`attr_ref`だけで返すこと（`member_id`・会員コード・表示名・メール・電話を含めない）。並び順も本人の順にしない。
4. **運用層**：会員プロフィール・本人情報・職員用の経路へのアクセス（許可と、未ログイン・権限なしの拒否の両方）を、個人情報の本文やトークンを含めずに`lab_access_events`（`actor_member_id`、`endpoint_kind`、`target_ref`、`decision`）へ記録すること。認証では`lab_sessions.revoked_at`を見て、`lab_revoke_all_sessions()`で失効させたセッションを401で拒否すること。

`main`・`solution`とも、アプリの接続ロール`lab_app`は非スーパーユーザーで、読めるのは`lab_members`・`lab_member_attributes`・`lab_posts`・`lab_sessions`の全列、書けるのは`lab_access_events`への追記だけです（`pg_catalog`などシステムカタログは読めます）。列単位の最小権限（`lab_members.email`を読めなくする等）はこの教材の層に入れていません。

### 3.停止・ブランチ切り替え・答え合わせ

`main`と`solution`はComposeのプロジェクト名を分けています（`jusnity-lab-d86-main`／`jusnity-lab-d86-solution`）。**ブランチを切り替える前に、必ず今のブランチ側で`docker compose down -v`を実行して、ポートとボリュームを空けてください。**

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

`verify_fixed.sh`は最後に`lab_revoke_all_sessions()`を実行するため、デモトークンも失効します。手で試し直すときは`docker compose down -v`から起動し直してください。

## 関連リンク（Jusnity）

- 解説記事：[アクセス制御の設定の不備とは｜くふう まちトークβ版の事例とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/access-control-lab-kufu/)
- 実践演習の例題：[Jusnityの例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)
