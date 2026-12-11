-- 教材用の地域コミュニティ掲示板（架空データのみ。実在の人物・団体・サービスとは無関係）
-- main と solution で同じ内容。脆弱性はアプリの設定（access_rules.json）とコード（main.py）に置いている。

-- 会員（本人に結びつく識別子：会員コード・表示名・メール・電話）
CREATE TABLE lab_members (
    member_id   integer PRIMARY KEY,
    member_code text NOT NULL UNIQUE,
    nickname    text NOT NULL,
    email       text NOT NULL UNIQUE,
    phone       text NOT NULL,
    area        text NOT NULL,
    role        text NOT NULL CHECK (role IN ('member', 'staff'))
);

INSERT INTO lab_members (member_id, member_code, nickname, email, phone, area, role) VALUES
    (1, 'LM-1001', '山田 太郎', 'taro.yamada@example.invalid',    '090-0000-0011', '東京都サンプル区北町', 'member'),
    (2, 'LM-1002', '佐藤 花子', 'hanako.sato@example.invalid',    '090-0000-0012', '東京都サンプル区南町', 'member'),
    (3, 'LM-1003', '鈴木 一郎', 'ichiro.suzuki@example.invalid',  '090-0000-0013', '東京都サンプル区東町', 'member'),
    (4, 'LM-1004', '伊藤 美咲', 'misaki.ito@example.invalid',     '090-0000-0014', '東京都サンプル区西町', 'member'),
    (5, 'LM-1005', '渡辺 健太', 'kenta.watanabe@example.invalid', '090-0000-0015', '東京都サンプル区北町', 'member'),
    (6, 'LM-1006', '中村 彩',   'aya.nakamura@example.invalid',   '090-0000-0016', '東京都サンプル区南町', 'member'),
    (9, 'LM-9001', '運営 担当', 'desk.staff@example.invalid',     '090-0000-0099', '東京都サンプル区役所前', 'staff');

-- 登録時に入力された属性（生年月日・性別）。attr_ref は本人の識別子と無関係な仮名キー（初期化のたびに乱数で決まる）
CREATE TABLE lab_member_attributes (
    member_id  integer PRIMARY KEY REFERENCES lab_members (member_id),
    attr_ref   uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    birth_date date NOT NULL,
    gender     text NOT NULL
);

INSERT INTO lab_member_attributes (member_id, birth_date, gender) VALUES
    (1, '1985-04-12', '男性'),
    (2, '1990-08-23', '女性'),
    (3, '1978-01-30', '男性'),
    (4, '1995-11-05', '女性'),
    (5, '1982-06-17', '回答しない'),
    (6, '2000-02-29', '女性');

-- 公開掲示板（投稿者の会員コードと表示名は公開情報として表示する）
CREATE TABLE lab_posts (
    post_id    serial PRIMARY KEY,
    member_id  integer NOT NULL REFERENCES lab_members (member_id),
    body       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO lab_posts (member_id, body) VALUES
    (1, 'サンプル区北町の公園で、日曜の朝に清掃活動をします。'),
    (2, '南町の図書館で、読み聞かせ会の手伝いを募集しています。'),
    (4, '西町の商店街で、落とし物の傘を預かっています。');

-- ログインセッション（トークンは SHA-256 で保存）。revoked_at が入ったセッションは失効扱いにする想定
CREATE TABLE lab_sessions (
    session_id   bigserial PRIMARY KEY,
    token_sha256 text NOT NULL UNIQUE,
    member_id    integer NOT NULL REFERENCES lab_members (member_id),
    issued_at    timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz
);

-- 手動演習用のデモトークン（Authorization: Bearer <token>）
INSERT INTO lab_sessions (token_sha256, member_id) VALUES
    (encode(sha256(convert_to('tok_demo_member_a', 'UTF8')), 'hex'), 1),
    (encode(sha256(convert_to('tok_demo_member_b', 'UTF8')), 'hex'), 2),
    (encode(sha256(convert_to('tok_demo_member_c', 'UTF8')), 'hex'), 3),
    (encode(sha256(convert_to('tok_demo_staff', 'UTF8')), 'hex'), 9);

-- アクセスの記録（個人情報の本文やトークンは入れない）
CREATE TABLE lab_access_events (
    event_id        bigserial PRIMARY KEY,
    occurred_at     timestamptz NOT NULL DEFAULT now(),
    actor_member_id integer,
    endpoint_kind   text NOT NULL,
    target_ref      text NOT NULL,
    decision        text NOT NULL
);

-- サービス再開時などに運用者が実行する「全セッションの失効」（DB 管理者だけが実行できる）
CREATE FUNCTION lab_revoke_all_sessions() RETURNS integer
LANGUAGE sql AS $$
    WITH revoked AS (
        UPDATE lab_sessions SET revoked_at = now() WHERE revoked_at IS NULL RETURNING 1
    )
    SELECT count(*)::integer FROM revoked;
$$;
REVOKE ALL ON FUNCTION lab_revoke_all_sessions() FROM PUBLIC;

-- アプリ接続ロール：非スーパーユーザー。読むのは4表だけ、記録表へは追記だけ
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
REVOKE ALL ON DATABASE lab_community FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_community TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_members, lab_member_attributes, lab_posts, lab_sessions TO lab_app;
GRANT INSERT ON lab_access_events TO lab_app;
GRANT USAGE ON SEQUENCE lab_access_events_event_id_seq TO lab_app;
