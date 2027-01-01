<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
    <img src="docs/assets/logo.png" alt="Omamori logo" width="320">
  </picture>
</p>

# Omamori (お守り)

[English](README.md)

**Omamori は、Web アプリを攻撃する自律型 AI ハッカーをブロックするツールです。**

ARTEX、Strix、HexStrike のような AI ペネトレーションテストツールは、人がいなくても Web サイトの弱点を探せます。
Omamori はアクセスログを読み、攻撃の動きを見つけて、その相手をしばらくブロックします。

小さなプログラム 1 つで動きます。データベースも、ダッシュボードも、AI の API キーも必要ありません。

> **状況: まだ新しく、効果は証明されていません。** ARTEX のソースコードを読んで設計し、一般的な攻撃ツールでテストしました。
> 本物の AI エージェントとの対戦は**まだしていません**。

## 使い方

Go 1.26.12 以上が必要です。

```sh
go build -o omamori ./cmd/omamori
./omamori demo                                # 作り物のデータで動きを見る
./omamori check /var/log/nginx/access.log     # 古いログを調べる(何も変更しません)
./omamori trap                                # わなのページを作る
./omamori guard /var/log/nginx/access.log     # 見張る(練習モード: だれもブロックしません)
```

数日間、練習モードで様子を見てください。普通の利用者が `PRACTICE` と表示されなければ、`--block cloudflare` または
`--block nginx` を付けると、本当にブロックします。

```sh
./omamori status                  # ブロック中の相手
./omamori unblock 203.0.113.5     # ブロックを解除する
```

## できないこと

- アプリの弱点は直しません。他人のデータを見る攻撃や、同じ支払いを同時に送る攻撃は、アプリ側で防いでください。
- ログに書かれていないこと(フォームや JSON の中身)は見えません。
- 攻撃者の最初の数回のリクエストは通ります。
- たくさんの IP アドレスを使う攻撃者は、別のアドレスから戻ってくることができます。
- 関係のない人をブロックしてしまうことがあります。

設定、点数のしくみ、AI による判定、テスト結果は[英語の README](README.md) にあります。

**ライセンス:** MITNC-1.0。[LICENSE](LICENSE) を見てください。
