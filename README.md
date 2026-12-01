# Create signed URLs with a limited lifetime

[![Latest version on crates.io](https://img.shields.io/crates/v/spatie-url-signer.svg?style=flat-square)](https://crates.io/crates/spatie-url-signer)
[![Tests](https://img.shields.io/github/actions/workflow/status/spatie/url-signer-rust/ci.yml?branch=main&style=flat-square)](https://github.com/spatie/url-signer-rust/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](https://github.com/spatie/url-signer-rust/blob/main/LICENSE.md)
[![Total downloads](https://img.shields.io/crates/d/spatie-url-signer.svg?style=flat-square)](https://crates.io/crates/spatie-url-signer)

Create URLs with an expiration date and a signature. URLs signed by the PHP package can be validated in Rust, and vice versa.

```rust
# fn main() -> Result<(), spatie_url_signer::Error> {
use spatie_url_signer::Sha256UrlSigner;

let url_signer = Sha256UrlSigner::new("randomkey")?;
let signed_url = url_signer.sign("https://myapp.com", 30)?;

// The generated URL will be valid for 30 seconds.
assert!(url_signer.validate(&signed_url));
# Ok(())
# }
```

## Support us

[<img src="https://spatie.be/github-ad-image/url-signer-rust.jpg" width="419px" />](https://spatie.be/github-ad-click/url-signer-rust)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Documentation

All documentation is available [on our documentation site](https://spatie.be/docs/url-signer-rust/v1/introduction).

You can install the package with Cargo:

```sh
cargo add spatie-url-signer
```

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details.

## Security vulnerabilities

Please review [our security policy](SECURITY.md) on how to report security vulnerabilities.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [Sebastian De Deyne](https://github.com/sebastiandedeyne)
- [All contributors](https://github.com/spatie/url-signer-rust/graphs/contributors)

## License

The MIT License (MIT). See [LICENSE.md](https://github.com/spatie/url-signer-rust/blob/main/LICENSE.md).
