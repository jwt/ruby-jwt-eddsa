# jwt-eddsa

[![Gem Version](https://badge.fury.io/rb/jwt-eddsa.svg)](https://badge.fury.io/rb/jwt-eddsa)
[![Build status](https://github.com/jwt/ruby-jwt-eddsa/actions/workflows/test.yml/badge.svg)](https://github.com/jwt/ruby-jwt-eddsa/actions/workflows/test.yml)

A library extending the ruby-jwt gem with EdDSA algorithms. Based on [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037).

## Installation

Add the gem to your Gemfile:

```
gem "jwt-eddsa"
```

And in your application add the following require:

```
require "jwt/eddsa"
```

## Usage

```ruby
private_key = Ed25519::SigningKey.new("b" * 32)
token = JWT.encode({pay: "load"}, private_key, "EdDSA")
payload, header = JWT.decode(token, private_key.verify_key, true, algorithm: "EdDSA")
```

Two algorithm names are supported for Ed25519 keys:

- `EdDSA`, from [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037). Most JWT libraries support it.
- `Ed25519`, from [RFC 9864](https://datatracker.ietf.org/doc/html/rfc9864), which deprecates `EdDSA` in favour of names that identify the curve.

The name you sign with is written to the `alg` header, and a token only verifies when its name is allowed. A token signed with `Ed25519` is rejected when only `EdDSA` is allowed, and the other way round.

An OKP JWK without `alg` signs with `EdDSA`. To sign with `Ed25519`, create the JWK with `alg: "Ed25519"`.

### Upgrading to 2.0

`ED25519` used to be an alias that signed tokens with `"alg": "EdDSA"`. It now means the RFC 9864 algorithm and writes `"alg": "Ed25519"`, because algorithm names are looked up regardless of case. If the tokens you sign must keep `"alg": "EdDSA"`, for example because the verifier only allows `EdDSA`, sign with `EdDSA` instead.

OKP JWKs must specify `crv: "Ed25519"` to provide a signing or verification key.
Requesting a key with a missing or unsupported curve (including `X25519` and
`Ed448`) raises `JWT::JWKError`. Such JWKs can still be imported, so an unrelated
key in a mixed JWKS does not prevent verification with a selected Ed25519 key.

## Development

```
bundle install
bundle exec rake
```

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/jwt/ruby-jwt-eddsa. This project is intended to be a safe, welcoming space for collaboration, and contributors are expected to adhere to the [code of conduct](https://github.com/jwt/ruby-jwt-eddsa/blob/main/CODE_OF_CONDUCT.md).

In this repository, pull request titles must follow the [Conventional Commit](https://www.conventionalcommits.org/) specification to ensure clear and consistent communication of changes.

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).

## Code of Conduct

Everyone interacting in the jwt-eddsa project's codebases, issue trackers, chat rooms and mailing lists is expected to follow the [code of conduct](https://github.com/jwt/ruby-jwt-eddsa/blob/main/CODE_OF_CONDUCT.md).
