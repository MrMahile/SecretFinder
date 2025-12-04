package main

import (
	"encoding/base64"
	"encoding/xml"
	"flag"
	"fmt"
	ht "html"
	"io/ioutil"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Regex patterns for secret detection
var regexPatterns = map[string]string{
	"google_api":                `AIza[0-9A-Za-z-_]{35}`,
	"firebase":                  `AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}`,
	"google_captcha":            `6L[0-9A-Za-z-_]{38}|^6[0-9a-zA-Z_-]{39}$`,
	"google_oauth":              `ya29\.[0-9A-Za-z\-_]+`,
	"amazon_aws_access_key_id":  `A[SK]IA[0-9A-Z]{16}`,
	"amazon_mws_auth_toke":      `amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
	"amazon_aws_url":            `s3\.amazonaws.com[/]+|[a-zA-Z0-9_-]*\.s3\.amazonaws.com`,
	"amazon_aws_url2":           `([a-zA-Z0-9-\.\_]+\.s3\.amazonaws\.com|s3://[a-zA-Z0-9-\.\_]+|s3-[a-zA-Z0-9-\.\_\/]+|s3.amazonaws.com/[a-zA-Z0-9-\.\_]+|s3.console.aws.amazon.com/s3/buckets/[a-zA-Z0-9-\.\_]+)`,
	"facebook_access_token":     `EAACEdEose0cBA[0-9A-Za-z]+`,
	"authorization_basic":        `basic [a-zA-Z0-9=:_\+\/-]{5,100}`,
	"authorization_bearer":       `bearer [a-zA-Z0-9_\-\.=:_\+\/]{5,100}`,
	"authorization_api":         `api[key|_key|\s+]+[a-zA-Z0-9_\-]{5,100}`,
	"mailgun_api_key":           `key-[0-9a-zA-Z]{32}`,
	"twilio_api_key":            `SK[0-9a-fA-F]{32}`,
	"twilio_account_sid":        `AC[a-zA-Z0-9_\-]{32}`,
	"twilio_app_sid":             `AP[a-zA-Z0-9_\-]{32}`,
	"paypal_braintree_access_token": `access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`,
	"square_oauth_secret":       `sq0csp-[ 0-9A-Za-z\-_]{43}|sq0[a-z]{3}-[0-9A-Za-z\-_]{22,43}`,
	"square_access_token":       `sqOatp-[0-9A-Za-z\-_]{22}|EAAA[a-zA-Z0-9]{60}`,
	"stripe_standard_api":       `sk_live_[0-9a-zA-Z]{24}`,
	"stripe_restricted_api":     `rk_live_[0-9a-zA-Z]{24}`,
	"github_access_token":       `[a-zA-Z0-9_-]*:[a-zA-Z0-9_\-]+@github\.com*`,
	"rsa_private_key":           `-----BEGIN RSA PRIVATE KEY-----`,
	"ssh_dsa_private_key":       `-----BEGIN DSA PRIVATE KEY-----`,
	"ssh_dc_private_key":         `-----BEGIN EC PRIVATE KEY-----`,
	"pgp_private_block":          `-----BEGIN PGP PRIVATE KEY BLOCK-----`,
	"json_web_token":             `ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*$`,
	"slack_token":                `"api_token":"(xox[a-zA-Z]-[a-zA-Z0-9-]+)"`,
	"SSH_privKey":                `([-]+BEGIN [^\s]+ PRIVATE KEY[-]+[\s]*[^-]*[-]+END [^\s]+ PRIVATE KEY[-]+)`,
	"Heroku API KEY":             `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`,
	"possible_Creds":            `(?i)(password\s*[` + "`" + `=:\"]+\s*[^\s]+|password is\s*[` + "`" + `=:\"]*\s*[^\s]+|pwd\s*[` + "`" + `=:\"]*\s*[^\s]+|passwd\s*[` + "`" + `=:\"]+\s*[^\s]+)`,
}

// MatchResult represents a found secret
type MatchResult struct {
	Matched      string
	Name         string
	Context      []string
	MultiContext bool
}

// BurpItem represents an item from Burp Suite export
type BurpItem struct {
	XMLName  xml.Name `xml:"item"`
	URL      string   `xml:"url"`
	Response string   `xml:"response"`
}

// BurpItems represents the root of Burp Suite XML
type BurpItems struct {
	XMLName xml.Name   `xml:"items"`
	Items   []BurpItem `xml:"item"`
}

// HTML template
const htmlTemplate = `<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <style>
       h1 {
          font-family: sans-serif;
       }
       a {
          color: #000;
       }
       .text {
          font-size: 16px;
          font-family: Helvetica, sans-serif;
          color: #323232;
          background-color: white;
       }
       .container {
          background-color: #e9e9e9;
          padding: 10px;
          margin: 10px 0;
          font-family: helvetica;
          font-size: 13px;
          border-width: 1px;
          border-style: solid;
          border-color: #8a8a8a;
          color: #323232;
          margin-bottom: 15px;
       }
       .button {
          padding: 17px 60px;
          margin: 10px 10px 10px 0;
          display: inline-block;
          background-color: #f4f4f4;
          border-radius: .25rem;
          text-decoration: none;
          -webkit-transition: .15s ease-in-out;
          transition: .15s ease-in-out;
          color: #333;
          position: relative;
       }
       .button:hover {
          background-color: #eee;
          text-decoration: none;
       }
       .github-icon {
          line-height: 0;
          position: absolute;
          top: 14px;
          left: 24px;
          opacity: 0.7;
       }
  </style>
  <title>LinkFinder Output</title>
</head>
<body contenteditable="true">
  %s

  <a class='button' contenteditable='false' href='https://github.com/m4ll0k/SecretFinder/issues/new' rel='nofollow noopener noreferrer' target='_blank'><span class='github-icon'><svg height="24" viewbox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg">
  <path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22" fill="none" stroke="#000" stroke-linecap="round" stroke-linejoin="round" stroke-width="2"></path></svg></span> Report an issue.</a>
</body>
</html>
`

// getContext extracts context around matches
func getContext(matches []string, content, name, rex string) []MatchResult {
	var results []MatchResult
	seen := make(map[string]bool)
	
	for _, match := range matches {
		if seen[match] {
			continue
		}
		seen[match] = true
		
		// Find context around the match
		pattern := rex + regexp.QuoteMeta(match) + rex
		re := regexp.MustCompile("(?i)" + pattern)
		contextMatches := re.FindAllString(content, -1)
		
		// Remove duplicates
		uniqueContexts := make(map[string]bool)
		var contexts []string
		for _, ctx := range contextMatches {
			if !uniqueContexts[ctx] {
				uniqueContexts[ctx] = true
				contexts = append(contexts, ctx)
			}
		}
		
		results = append(results, MatchResult{
			Matched:      match,
			Name:         name,
			Context:      contexts,
			MultiContext: len(contexts) > 1,
		})
	}
	return results
}

// beautifyJS performs basic JavaScript beautification
func beautifyJS(content string) string {
	// Simple beautification: add newlines after semicolons and commas for large files
	if len(content) > 1000000 {
		content = strings.ReplaceAll(content, ";", ";\r\n")
		content = strings.ReplaceAll(content, ",", ",\r\n")
		return content
	}
	
	// For smaller files, do more comprehensive beautification
	var result strings.Builder
	indent := 0
	inString := false
	stringChar := byte(0)
	prevChar := byte(0)
	
	for i := 0; i < len(content); i++ {
		char := content[i]
		
		// Handle string literals
		if !inString && (char == '"' || char == '\'' || char == '`') {
			inString = true
			stringChar = char
			result.WriteByte(char)
			prevChar = char
			continue
		}
		
		if inString {
			result.WriteByte(char)
			if char == stringChar && prevChar != '\\' {
				inString = false
			}
			prevChar = char
			continue
		}
		
		// Handle braces
		if char == '{' {
			result.WriteByte(char)
			result.WriteString("\n")
			indent++
			result.WriteString(strings.Repeat("  ", indent))
			prevChar = char
			continue
		}
		
		if char == '}' {
			indent--
			if indent < 0 {
				indent = 0
			}
			result.WriteString("\n")
			result.WriteString(strings.Repeat("  ", indent))
			result.WriteByte(char)
			prevChar = char
			continue
		}
		
		// Handle semicolons
		if char == ';' {
			result.WriteByte(char)
			result.WriteString("\n")
			result.WriteString(strings.Repeat("  ", indent))
			prevChar = char
			continue
		}
		
		// Handle commas (in some contexts)
		if char == ',' {
			result.WriteByte(char)
			result.WriteString(" ")
			prevChar = char
			continue
		}
		
		result.WriteByte(char)
		prevChar = char
	}
	
	return result.String()
}

// parseFile parses content and finds secrets
func parseFile(content string, mode int, moreRegex *regexp.Regexp, noDup bool) []MatchResult {
	// Beautify if mode is 1
	if mode == 1 {
		content = beautifyJS(content)
	}
	
	var allItems []MatchResult
	
	// Process each regex pattern
	for name, pattern := range regexPatterns {
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			continue
		}
		
		if mode == 1 {
			// Find all matches with positions
			matches := re.FindAllString(content, -1)
			// Get unique matches
			uniqueMatches := make(map[string]bool)
			var matchList []string
			for _, m := range matches {
				if !uniqueMatches[m] {
					uniqueMatches[m] = true
					matchList = append(matchList, m)
				}
			}
			
			items := getContext(matchList, content, name, ".+?")
			allItems = append(allItems, items...)
		} else {
			matches := re.FindAllString(content, -1)
			for _, m := range matches {
				allItems = append(allItems, MatchResult{
					Matched:      m,
					Context:      []string{},
					Name:         name,
					MultiContext: false,
				})
			}
		}
	}
	
	// Remove duplicates if requested
	if noDup {
		seen := make(map[string]bool)
		var uniqueItems []MatchResult
		for _, item := range allItems {
			if !seen[item.Matched] {
				seen[item.Matched] = true
				uniqueItems = append(uniqueItems, item)
			}
		}
		allItems = uniqueItems
	}
	
	// Apply additional regex filter if provided
	if moreRegex != nil {
		var filteredItems []MatchResult
		for _, item := range allItems {
			if moreRegex.MatchString(item.Matched) {
				filteredItems = append(filteredItems, item)
			}
		}
		allItems = filteredItems
	}
	
	return allItems
}

// parseInput processes the input and returns URLs or file paths
func parseInput(input string, burp bool) ([]string, []BurpItem, error) {
	// Method 1 - URL
	schemes := []string{"http://", "https://", "ftp://", "file://", "ftps://"}
	for _, scheme := range schemes {
		if strings.HasPrefix(input, scheme) {
			return []string{input}, nil, nil
		}
	}
	
	// Method 2 - view-source:
	if strings.HasPrefix(input, "view-source:") {
		return []string{input[12:]}, nil, nil
	}
	
	// Method 3 - Burp file
	if burp {
		data, err := ioutil.ReadFile(input)
		if err != nil {
			return nil, nil, fmt.Errorf("error reading Burp file: %v", err)
		}
		
		var burpItems BurpItems
		if err := xml.Unmarshal(data, &burpItems); err != nil {
			return nil, nil, fmt.Errorf("error parsing Burp XML: %v", err)
		}
		
		return nil, burpItems.Items, nil
	}
	
	// Method 4 - folder with wildcard
	if strings.Contains(input, "*") {
		matches, err := filepath.Glob(input)
		if err != nil || len(matches) == 0 {
			return nil, nil, fmt.Errorf("input with wildcard does not match any files")
		}
		
		var paths []string
		for _, match := range matches {
			absPath, _ := filepath.Abs(match)
			paths = append(paths, "file://"+absPath)
		}
		return paths, nil, nil
	}
	
	// Method 5 - local file
	if _, err := os.Stat(input); err == nil {
		absPath, _ := filepath.Abs(input)
		return []string{"file://" + absPath}, nil, nil
	}
	
	return nil, nil, fmt.Errorf("file could not be found (maybe you forgot to add http/https)")
}

// extractJSURL extracts JavaScript URLs from HTML content
func extractJSURL(content, baseURL string, ignore, only string) ([]string, error) {
	doc, err := html.Parse(strings.NewReader(content))
	if err != nil {
		return nil, err
	}
	
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	
	baseScheme := parsedURL.Scheme
	baseHost := parsedURL.Host
	basePath := parsedURL.Path
	if basePath == "" {
		basePath = "/"
	}
	
	var allSrc []string
	seen := make(map[string]bool)
	
	var extractScripts func(*html.Node)
	extractScripts = func(n *html.Node) {
		if n.Type == html.ElementNode && n.DataAtom == atom.Script {
			for _, attr := range n.Attr {
				if attr.Key == "src" {
					src := attr.Val
					var fullURL string
					
					if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") ||
						strings.HasPrefix(src, "ftp://") || strings.HasPrefix(src, "ftps://") {
						fullURL = src
					} else if strings.HasPrefix(src, "//") {
						fullURL = baseScheme + ":" + src
					} else if strings.HasPrefix(src, "/") {
						fullURL = baseScheme + "://" + baseHost + src
					} else {
						fullURL = baseScheme + "://" + baseHost + basePath + src
					}
					
					if !seen[fullURL] {
						seen[fullURL] = true
						allSrc = append(allSrc, fullURL)
					}
					break
				}
			}
		}
		
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			extractScripts(c)
		}
	}
	
	extractScripts(doc)
	
	// Apply ignore filter
	if ignore != "" {
		ignoreList := strings.Split(ignore, ";")
		var filtered []string
		for _, src := range allSrc {
			shouldIgnore := false
			for _, ign := range ignoreList {
				if strings.Contains(src, ign) {
					shouldIgnore = true
					break
				}
			}
			if !shouldIgnore {
				filtered = append(filtered, src)
			}
		}
		allSrc = filtered
	}
	
	// Apply only filter
	if only != "" {
		onlyList := strings.Split(only, ";")
		var filtered []string
		for _, src := range allSrc {
			for _, on := range onlyList {
				if strings.Contains(src, on) {
					filtered = append(filtered, src)
					break
				}
			}
		}
		allSrc = filtered
	}
	
	return allSrc, nil
}

// sendRequest sends HTTP request or reads local file
func sendRequest(requestURL, cookie, headersStr, proxy string) ([]byte, error) {
	// Handle file:// protocol
	if strings.HasPrefix(requestURL, "file://") {
		filePath := strings.TrimPrefix(requestURL, "file://")
		return ioutil.ReadFile(filePath)
	}
	
	// Create HTTP client
	client := &http.Client{}
	
	// Set up proxy if provided
	if proxy != "" {
		proxyURL, err := url.Parse(proxy)
		if err == nil {
			client.Transport = &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
			}
		}
	}
	
	// Create request
	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return nil, err
	}
	
	// Set default headers
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36")
	req.Header.Set("Accept", "text/html, application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip")
	
	// Add cookies
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	
	// Parse custom headers
	if headersStr != "" {
		lines := strings.Split(headersStr, "\\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
		}
	}
	
	// Send request
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	
	return ioutil.ReadAll(resp.Body)
}

// htmlSave saves output to HTML file
func htmlSave(output, outputPath string) error {
	content := fmt.Sprintf(htmlTemplate, output)
	
	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("output can't be saved in %s due to exception: %v", outputPath, err)
	}
	defer file.Close()
	
	_, err = file.WriteString(content)
	if err != nil {
		return fmt.Errorf("error writing file: %v", err)
	}
	
	absPath, _ := filepath.Abs(outputPath)
	fmt.Printf("URL to access output: file://%s\n", absPath)
	
	// Try to open in browser (platform-specific)
	fileURL := "file:///" + strings.ReplaceAll(absPath, "\\", "/")
	switch runtime.GOOS {
	case "windows":
		exec.Command("cmd", "/c", "start", fileURL).Start()
	case "darwin":
		exec.Command("open", fileURL).Start()
	default:
		exec.Command("xdg-open", fileURL).Start()
	}
	
	return nil
}

// cliOutput prints results to CLI
func cliOutput(matched []MatchResult) {
	for _, match := range matched {
		fmt.Printf("%s\t->\t%s\n", match.Name, match.Matched)
	}
}

func main() {
	var (
		extract = flag.Bool("extract", false, "Extract all javascript links located in a page and process it")
		input   = flag.String("input", "", "Input a: URL, file or folder (required)")
		output  = flag.String("output", "output.html", "Where to save the file, including file name. Default: output.html")
		regex   = flag.String("regex", "", "RegEx for filtering purposes against found endpoint (e.g: ^/api/)")
		burp    = flag.Bool("burp", false, "Support burp exported file")
		cookie  = flag.String("cookie", "", "Add cookies for authenticated JS files")
		ignore  = flag.String("ignore", "", "Ignore js url, if it contain the provided string (string;string2..)")
		only    = flag.String("only", "", "Process js url, if it contain the provided string (string;string2..)")
		headers = flag.String("headers", "", "Set headers (\"Name:Value\\nName:Value\")")
		proxy   = flag.String("proxy", "", "Set proxy (host:port)")
	)
	
	flag.Parse()
	
	if *input == "" {
		fmt.Fprintf(os.Stderr, "Usage: %s [OPTIONS] use -h for help\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Error: -input is required\n")
		os.Exit(1)
	}
	
	// Remove trailing slash
	inputStr := strings.TrimSuffix(*input, "/")
	
	mode := 1
	if *output == "cli" {
		mode = 0
	}
	
	// Validate and add custom regex if provided
	var moreRegex *regexp.Regexp
	if *regex != "" {
		var err error
		moreRegex, err = regexp.Compile(*regex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "your go regex isn't valid: %v\n", err)
			os.Exit(1)
		}
		regexPatterns["custom_regex"] = *regex
	}
	
	var urls []string
	var burpItems []BurpItem
	
	if *extract {
		// Extract JS URLs from HTML page
		data, err := sendRequest(inputStr, *cookie, *headers, *proxy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error fetching URL: %v\n", err)
			os.Exit(1)
		}
		
		urls, err = extractJSURL(string(data), inputStr, *ignore, *only)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error extracting JS URLs: %v\n", err)
			os.Exit(1)
		}
	} else {
		// Parse input
		var err error
		urls, burpItems, err = parseInput(inputStr, *burp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}
	
	var outputHTML strings.Builder
	
	// Process URLs
	for _, urlStr := range urls {
		fmt.Printf("[ + ] URL: %s\n", urlStr)
		
		data, err := sendRequest(urlStr, *cookie, *headers, *proxy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error fetching %s: %v\n", urlStr, err)
			continue
		}
		
		matched := parseFile(string(data), mode, moreRegex, true)
		
		if *output == "cli" {
			cliOutput(matched)
		} else {
			outputHTML.WriteString(fmt.Sprintf("<h1>File: <a href=\"%s\" target=\"_blank\" rel=\"nofollow noopener noreferrer\">%s</a></h1>",
				ht.EscapeString(urlStr), ht.EscapeString(urlStr)))
			
			for _, match := range matched {
				namedStr := strings.ReplaceAll(match.Name, "_", " ")
				header := fmt.Sprintf("<div class=\"text\">%s", namedStr)
				var body strings.Builder
				
				if match.MultiContext {
					seen := make(map[string]bool)
					for _, context := range match.Context {
						if !seen[context] {
							seen[context] = true
							escapedCtx := ht.EscapeString(context)
							highlighted := strings.ReplaceAll(escapedCtx, ht.EscapeString(match.Matched),
								"<span style=\"background-color:yellow\">"+ht.EscapeString(match.Matched)+"</span>")
							body.WriteString(fmt.Sprintf("</a><div class=\"container\">%s</div></div>", highlighted))
						}
					}
				} else {
					context := ""
					if len(match.Context) > 0 {
						context = match.Context[0]
					}
					escapedCtx := ht.EscapeString(context)
					highlighted := strings.ReplaceAll(escapedCtx, ht.EscapeString(match.Matched),
						"<span style=\"background-color:yellow\">"+ht.EscapeString(match.Matched)+"</span>")
					body.WriteString(fmt.Sprintf("</a><div class=\"container\">%s</div></div>", highlighted))
				}
				
				outputHTML.WriteString(header + body.String())
			}
		}
	}
	
	// Process Burp items
	for _, item := range burpItems {
		fmt.Printf("[ + ] URL: %s\n", item.URL)
		
		// Decode base64 response
		decoded, err := base64.StdEncoding.DecodeString(item.Response)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error decoding Burp response: %v\n", err)
			continue
		}
		
		matched := parseFile(string(decoded), mode, moreRegex, true)
		
		if *output == "cli" {
			cliOutput(matched)
		} else {
			outputHTML.WriteString(fmt.Sprintf("<h1>File: <a href=\"%s\" target=\"_blank\" rel=\"nofollow noopener noreferrer\">%s</a></h1>",
				ht.EscapeString(item.URL), ht.EscapeString(item.URL)))
			
			for _, match := range matched {
				namedStr := strings.ReplaceAll(match.Name, "_", " ")
				header := fmt.Sprintf("<div class=\"text\">%s", namedStr)
				var body strings.Builder
				
				if match.MultiContext {
					seen := make(map[string]bool)
					for _, context := range match.Context {
						if !seen[context] {
							seen[context] = true
							escapedCtx := ht.EscapeString(context)
							highlighted := strings.ReplaceAll(escapedCtx, ht.EscapeString(match.Matched),
								"<span style=\"background-color:yellow\">"+ht.EscapeString(match.Matched)+"</span>")
							body.WriteString(fmt.Sprintf("</a><div class=\"container\">%s</div></div>", highlighted))
						}
					}
				} else {
					context := ""
					if len(match.Context) > 0 {
						context = match.Context[0]
					}
					escapedCtx := ht.EscapeString(context)
					highlighted := strings.ReplaceAll(escapedCtx, ht.EscapeString(match.Matched),
						"<span style=\"background-color:yellow\">"+ht.EscapeString(match.Matched)+"</span>")
					body.WriteString(fmt.Sprintf("</a><div class=\"container\">%s</div></div>", highlighted))
				}
				
				outputHTML.WriteString(header + body.String())
			}
		}
	}
	
	// Save HTML output
	if *output != "cli" {
		if err := htmlSave(outputHTML.String(), *output); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		}
	}
}

