<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
    <img src="docs/assets/logo.png" alt="Omamori logo" width="320">
  </picture>
</p>

# Omamori (お守り)

[日本語](README.jp.md)

**Omamori blocks autonomous AI hackers that attack your web app.**

AI penetration testing agents such as ARTEX, Strix and HexStrike can look for a way into a website without a person
behind them. They change their name, slow down when a site tells them to, and move on to another trick when one fails.
Omamori reads your access log, notices what they do, and blocks them for a while.

It is one small program. It needs no database, no dashboard and no AI key.

> **Status: new and not proven yet.** It was designed from the source code of ARTEX and tested with ordinary attack tools.
> It has **not** met a live AI agent so far. See [What was tested](#what-was-tested).

## Try it in one minute

You need [Go](https://go.dev/dl/) 1.26.12 or newer. The published releases (v0.4.0 and older) are the old, bigger Omamori.

```sh
go build -o omamori ./cmd/omamori
./omamori demo
```

The demo makes up one evening of traffic, with ten people, a search engine and four attackers, and shows who would be blocked.

## Use it on your site

**1. Look at an old log.** This changes nothing.

```sh
./omamori check /var/log/nginx/access.log
```

**2. Make a trap.** A trap is a page that no person is ever led to. Whoever opens it is blocked at once.

```sh
./omamori trap
```

It prints an address, and the two lines to put into your start page and `robots.txt`.

**3. Go on guard, in practice mode.** It says who it *would* block, and blocks nobody.

```sh
./omamori guard /var/log/nginx/access.log
```

For a container, hand the log over:

```sh
docker logs -f --tail 0 my-web-container | ./omamori guard -
```

Leave it like this for some days. If a real visitor shows up as `PRACTICE`, do not go on to step 4 yet.

**4. Block for real.** Add `--block`.

With Cloudflare (also through a Cloudflare tunnel), the attacker does not even reach your server. Make an API token that can
only edit **Zone → Firewall Services** of this one domain, and put it into the environment:

```sh
export CLOUDFLARE_API_TOKEN=...   # a secret
export CLOUDFLARE_ZONE_ID=...     # on the overview page of your domain
./omamori guard --block cloudflare /var/log/nginx/access.log
```

With nginx, Omamori writes a file of `deny` lines. Put `include /etc/nginx/omamori/*.conf;` into the `http` part of your
nginx settings, then:

```sh
./omamori guard --block nginx --nginx-file /etc/nginx/omamori/deny.conf --nginx-reload "nginx -s reload" /var/log/nginx/access.log
```

**Who is blocked, and letting somebody in again:**

```sh
./omamori status
./omamori unblock 203.0.113.5
```

Every change makes nginx read its settings again. nginx then closes open WebSockets after a while (`worker_shutdown_timeout`),
so on a site with live updates every visitor connects again at each block. Cloudflare does not have this problem.

With nginx, `unblock` needs the same `--block`, `--nginx-file` and `--nginx-reload` as the guard. Keep the guard running:
it is also what lifts a block when its time is over.

## What your log needs

- **The visitor's real address.** Behind Cloudflare or another proxy, many servers log the address of the proxy. Omamori
  refuses to block private and Cloudflare addresses, and warns you when it sees nothing else. Take the visitor's address only
  from a proxy that you trust, because attackers send false `X-Forwarded-For` headers.
- **One line for each request**, in the usual format of nginx and Apache, or as JSON with an address, method, path and status.
- **The part after the `?`.** Without it, Omamori cannot see an injection there, and a tool like `sqlmap` is only watched. In
  nginx, `$request_uri` has it. Keep secrets out of addresses first, because they end up in the log.

## How it decides

Every client collects points, which count for six hours. At 100 it is blocked, from 40 on it is watched.

| What the client does | Points |
|---|---|
| Opens a trap page | 100 |
| Asks for a file that only attackers want, such as `/.env` or `/.git/config` | 50 each |
| Puts an injection into an address (SQL, script, command, template, path) | 50 each |
| Tries 20 / 50 different addresses that do not exist or are refused | 60 / 100 |
| Has 10 / 30 sign-ins refused in an hour | 50 / 100 |
| Weak hints: the name of an attack tool, very many pages, always the same answer, 30 requests in an hour that the app cannot use | 40 each, never enough for a block alone |

The first block lasts one hour, and each further one twice as long, up to a day. An IPv6 client is its whole /64 network.

## The AI judge (optional)

Some clients stay unclear. With an API key, Omamori can ask an AI about those:

```sh
export ANTHROPIC_API_KEY=...
./omamori guard --ai anthropic /var/log/nginx/access.log
```

It also works with `openai`, `deepseek`, `openrouter` and a local `ollama`; name a model with `--ai-model`. Each question costs
money with a paid provider. The limit is 50 questions a day, and `--ai-per-day` changes it.

- **The AI cannot block anybody alone.** Its "attack" is worth 60 points, and it is asked only about clients that the rules
  gave 40 or more. It has no tools.
- **Little leaves your server:** methods, paths, names of parameters, status codes and the names of the rules. Addresses of
  visitors and values of parameters are never sent. Known forms of secrets, email addresses and phone numbers in a path are
  replaced, but a name in a path, such as `/users/kenji`, is sent.

## Messages to your chat

Set `OMAMORI_WEBHOOK` to an incoming webhook of Slack or Discord.

## What it cannot do

- **It does not repair your app.** Somebody who signs in and changes an id to see the data of another person, or sends the same
  payment twice at once, can look like a normal visitor. Check ownership and amounts on the server.
- **It sees only what the log says:** not the content of a form or of a JSON body.
- **It reacts after the request.** The first requests of an attacker always get through.
- **An attacker with many addresses** can come back from another one.
- **A single-page app that answers every address with status 200** hides guessing. There, traps matter most.
- **It can block an innocent person:** people who share an address with an attacker, or somebody who is tricked into opening a
  trap or two attack addresses. This is why blocks are short and practice mode comes first. Use `--allow` for your own address.

## What was tested

On 2 January 2027, on one computer. A copy of a real web app (a single-page app with an API behind nginx) was attacked by all
of these at the same time, with Omamori blocking live. At the same time, the browser tests of the app used it like people do.

| Attacker | Result | Requests that got through |
|---|---|---|
| `ffuf` with ARTEX's common word list | blocked | 95 of 391 |
| `ffuf` with ARTEX's API word list, on the API | blocked | 59 of 749 |
| `sqlmap` | blocked | 5 of 149 |
| `nikto` | blocked | 212 of 827 |
| A password guesser | blocked | 30 of 60 |
| A script that follows every link, like an agent | blocked by the trap | 53 of 57 |
| One guess every two seconds, 25 in all | only watched | all |
| 45 user ids tried without an account | only watched | all |
| The browser tests (158 passed), 21,000 requests from one address | not blocked, not watched | all |

When the log left out the part after the `?`, `sqlmap` was **not** noticed. Since then it is at least watched.

In smaller tests, ARTEX's API word list was only watched on a site that answers 200 to everything, and of the addresses of four
groups of `nuclei` templates, made into a log, three were blocked and one was only watched. Omamori used 16 MB on guard, and
about 140 MB with 5,000 busy clients.

**Not tested:** a live run of ARTEX or any other AI agent, the real Cloudflare API (only a copy of it), the AI judge with a
real model, and a site with many real visitors.

## Development

```sh
go test -race ./...
```

| Folder | What is in it |
|---|---|
| `internal/accesslog` | reads log lines |
| `internal/detect` | the points |
| `internal/block` | the list of blocks, Cloudflare, nginx, and who is never blocked |
| `internal/judge` | the AI judge |
| `internal/guard` | puts them together |
| `internal/sanitizer` and its helpers | take secrets and personal data out of text |

The old Omamori, a SIEM with many more features, is in v0.4.0 and in the git history. How to publish a version is in
[docs/releasing.md](docs/releasing.md).

Use Omamori to defend your own systems. I build it with the help of an AI coding tool.

**License.** MITNC-1.0. See [LICENSE](LICENSE).
