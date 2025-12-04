# SecretFinder (Go Version)

SecretFinder is a Go-based tool for discovering sensitive data like API keys, access tokens, authorizations, JWTs, and other secrets in JavaScript files. It uses regular expressions to scan JavaScript files and identify potential security vulnerabilities.

## Features

- 🔍 **Comprehensive Secret Detection**: Detects various types of secrets including:
  - Google API keys, Firebase tokens, OAuth tokens, Captcha keys
  - Amazon AWS access keys, MWS auth tokens, S3 URLs
  - Facebook access tokens
  - Authorization headers (Basic, Bearer, API keys)
  - Mailgun, Twilio, PayPal, Square, Stripe API keys
  - GitHub access tokens
  - Private keys (RSA, DSA, EC, SSH, PGP)
  - JSON Web Tokens (JWT)
  - Slack tokens
  - Heroku API keys
  - Possible credentials (passwords)

- 🌐 **Multiple Input Methods**:
  - URLs (HTTP/HTTPS/FTP)
  - Local files
  - Folders with wildcards
  - Burp Suite exported XML files
  - HTML pages with JavaScript extraction

- 📊 **Output Formats**:
  - HTML report with highlighted matches
  - CLI/STDOUT output for quick scanning

- ⚙️ **Advanced Options**:
  - Custom regex filtering
  - Cookie support for authenticated requests
  - Custom HTTP headers
  - Proxy support
  - JavaScript beautification for better context extraction
  - Filter JavaScript URLs by inclusion/exclusion patterns

## Installation

### Prerequisites

- Go 1.25.4 or higher

### Build from Source

```bash
git clone https://github.com/mrmahile/SecretFinder.git
cd SecretFinder
go mod tidy
go build -o SecretFinder SecretFinder.go
```

### Install Globally

```bash
go install github.com/mrmahile/SecretFinder/SecretFinder.go
```

## Usage

### Basic Usage

```bash
# Scan a JavaScript file from URL
./SecretFinder -input https://example.com/script.js -output results.html

# Scan a local JavaScript file
./SecretFinder -input /path/to/file.js -output results.html

# CLI output (faster, no beautification)
./SecretFinder -input https://example.com/script.js -output cli
```

### Command-Line Options

| Flag | Short | Description | Required |
|------|-------|-------------|----------|
| `-input` | `-i` | Input: URL, file, or folder | Yes |
| `-output` | `-o` | Output file path (default: `output.html`). Use `cli` for stdout | No |
| `-extract` | `-e` | Extract all JavaScript links from a page and process them | No |
| `-regex` | `-r` | Custom regex for filtering found secrets (e.g., `^/api/`) | No |
| `-burp` | `-b` | Support Burp Suite exported XML file | No |
| `-cookie` | `-c` | Add cookies for authenticated JS files | No |
| `-ignore` | `-g` | Ignore JS URLs containing these strings (separated by `;`) | No |
| `-only` | `-n` | Process only JS URLs containing these strings (separated by `;`) | No |
| `-headers` | `-H` | Set custom headers (`Name:Value\nName:Value`) | No |
| `-proxy` | `-p` | Set proxy (format: `host:port`) | No |

### Usage Examples

#### Scan a Single JavaScript File

```bash
./SecretFinder -input https://example.com/app.js -output results.html
```

#### Extract and Scan All JavaScript Files from a Web Page

```bash
./SecretFinder -input https://example.com -extract -output results.html
```

#### CLI Output (Fast Mode)

```bash
./SecretFinder -input https://example.com/app.js -output cli
```

#### Filter JavaScript URLs

```bash
# Ignore certain JavaScript files
./SecretFinder -input https://example.com -extract -ignore "jquery;bootstrap;cdn.jsdelivr.net"

# Process only specific JavaScript files
./SecretFinder -input https://example.com -extract -only "app.js;main.js"
```

#### Use Custom Regex Filter

```bash
./SecretFinder -input https://example.com/app.js -output cli -regex "apikey=[a-zA-Z0-9]+"
```

#### Authenticated Requests

```bash
# With cookies
./SecretFinder -input https://example.com/app.js -cookie "sessionid=abc123; csrftoken=xyz789"

# With custom headers
./SecretFinder -input https://example.com/app.js -headers "Authorization:Bearer token123\nX-Custom-Header:value"
```

#### Using Proxy

```bash
./SecretFinder -input https://example.com/app.js -proxy 127.0.0.1:8080
```

#### Scan Local Files

```bash
# Single file
./SecretFinder -input /path/to/file.js -output results.html

# Multiple files with wildcard
./SecretFinder -input "/path/to/js/*.js" -output results.html
```

#### Burp Suite Integration

```bash
./SecretFinder -input burp_export.xml -burp -output results.html
```

#### Complete Example with All Options

```bash
./SecretFinder \
  -input https://example.com \
  -extract \
  -output cli \
  -cookie "sessionid=abc123" \
  -headers "X-API-Key:test123\nX-Request-ID:456" \
  -proxy 127.0.0.1:8080 \
  -regex "apikey=[a-zA-Z0-9]+" \
  -ignore "jquery;bootstrap"
```

## Supported Input Types

1. **URLs**: `http://`, `https://`, `ftp://`, `ftps://`, `file://`
2. **View Source URLs**: `view-source:https://example.com`
3. **Local Files**: Absolute or relative file paths
4. **Wildcard Patterns**: `*.js`, `/path/to/js/*.js`
5. **Burp Suite XML**: Exported Burp Suite files (requires `-burp` flag)
6. **HTML Pages**: With `-extract` flag, extracts and processes all JavaScript files

## Detected Secret Types

The tool searches for the following patterns:

| Pattern Name | Description |
|--------------|-------------|
| `google_api` | Google API keys (AIza...) |
| `firebase` | Firebase tokens |
| `google_captcha` | Google reCAPTCHA keys |
| `google_oauth` | Google OAuth tokens |
| `amazon_aws_access_key_id` | AWS access key IDs |
| `amazon_mws_auth_toke` | Amazon MWS auth tokens |
| `amazon_aws_url` | AWS S3 URLs |
| `amazon_aws_url2` | Extended AWS S3 URL patterns |
| `facebook_access_token` | Facebook access tokens |
| `authorization_basic` | Basic authorization headers |
| `authorization_bearer` | Bearer token headers |
| `authorization_api` | API key headers |
| `mailgun_api_key` | Mailgun API keys |
| `twilio_api_key` | Twilio API keys |
| `twilio_account_sid` | Twilio account SIDs |
| `twilio_app_sid` | Twilio app SIDs |
| `paypal_braintree_access_token` | PayPal Braintree tokens |
| `square_oauth_secret` | Square OAuth secrets |
| `square_access_token` | Square access tokens |
| `stripe_standard_api` | Stripe standard API keys |
| `stripe_restricted_api` | Stripe restricted API keys |
| `github_access_token` | GitHub access tokens |
| `rsa_private_key` | RSA private keys |
| `ssh_dsa_private_key` | DSA private keys |
| `ssh_dc_private_key` | EC private keys |
| `pgp_private_block` | PGP private key blocks |
| `json_web_token` | JWT tokens |
| `slack_token` | Slack API tokens |
| `SSH_privKey` | SSH private keys (generic) |
| `Heroku API KEY` | Heroku API keys |
| `possible_Creds` | Possible password/credential patterns |

## Output Formats

### HTML Output

When using HTML output (default), the tool generates a formatted HTML report with:
- Clickable links to source files
- Highlighted matches with context
- Multiple context views for repeated matches
- Styled containers for easy reading

The HTML file will automatically open in your default browser after generation.

### CLI Output

When using `-output cli`, results are printed to stdout in a tab-separated format:
```
pattern_name	->	matched_value
```

This mode is faster as it skips JavaScript beautification.

## Adding Custom Regex Patterns

To add custom regex patterns, edit `SecretFinder.go` and add entries to the `regexPatterns` map:

```go
var regexPatterns = map[string]string{
    // ... existing patterns ...
    "my_custom_pattern": `your_regex_pattern_here`,
    "example_api_key":  `^example\w+{10,50}`,
}
```

## JavaScript Beautification

When using HTML output mode, the tool performs basic JavaScript beautification to:
- Improve readability
- Extract better context around matches
- Handle large files efficiently (>1MB files use simplified beautification)

CLI mode skips beautification for faster processing.

## Error Handling

The tool handles various error scenarios:
- Invalid URLs or unreachable endpoints
- File not found errors
- Invalid regex patterns
- Burp XML parsing errors
- Network errors (with proxy/authentication)

Errors are printed to stderr, and the tool continues processing other inputs when possible.

## Dependencies

- `golang.org/x/net/html` - HTML parsing and JavaScript URL extraction

## License

See LICENSE file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Author

Based on the original Python version by [m4ll0k](https://github.com/m4ll0k/SecretFinder)

Go port by [mrmahile](https://github.com/mrmahile)

## Acknowledgments

- Original SecretFinder: [m4ll0k/SecretFinder](https://github.com/m4ll0k/SecretFinder)
- Inspired by: [LinkFinder](https://github.com/GerbenJavado/LinkFinder)

