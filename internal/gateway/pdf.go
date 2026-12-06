package gateway

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

const pdfMagicScanLimit = 64

// HasPDFMagic checks for the "%PDF-" header within the first 64 bytes of a response.
func HasPDFMagic(head []byte) bool {
	if len(head) > pdfMagicScanLimit {
		head = head[:pdfMagicScanLimit]
	}
	return bytes.Contains(head, []byte("%PDF-"))
}

// LooksLikeHTML performs a quick heuristic check on content type or leading bytes.
func LooksLikeHTML(contentType string, head []byte) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") {
		return true
	}
	trimmed := bytes.TrimSpace(head)
	return len(trimmed) > 0 && trimmed[0] == '<'
}

// ExtractCitationPDFURL inspects an academic landing page HTML document for:
//  1. <meta name="citation_pdf_url" content="...">
//  2. <link rel="alternate" type="application/pdf" href="...">
//  3. <a href="..."> pointing directly to a PDF link
//
// Relative URLs are resolved against baseURL and only https:// URLs are returned.
func ExtractCitationPDFURL(baseURL *url.URL, htmlBody []byte) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(htmlBody))

	var (
		linkCandidate   string
		anchorCandidate string
	)

	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if linkCandidate != "" {
				return linkCandidate, true
			}
			if anchorCandidate != "" {
				return anchorCandidate, true
			}
			return "", false

		case html.StartTagToken, html.SelfClosingTagToken:
			tn, hasAttr := z.TagName()
			if !hasAttr {
				continue
			}
			tag := strings.ToLower(string(tn))
			if tag != "meta" && tag != "link" && tag != "a" {
				continue
			}
			attrs := readTagAttrs(z)

			switch tag {
			case "meta":
				if strings.EqualFold(attrs["name"], "citation_pdf_url") {
					if resolved, ok := resolveHTTPSURL(baseURL, attrs["content"]); ok {
						return resolved, true
					}
				}
			case "link":
				if linkCandidate == "" &&
					strings.Contains(strings.ToLower(attrs["type"]), "application/pdf") {
					if resolved, ok := resolveHTTPSURL(baseURL, attrs["href"]); ok {
						linkCandidate = resolved
					}
				}
			case "a":
				if anchorCandidate == "" {
					href := attrs["href"]
					if isLikelyPDFHref(href, attrs["type"]) {
						if resolved, ok := resolveHTTPSURL(baseURL, href); ok {
							anchorCandidate = resolved
						}
					}
				}
			}
		}
	}
}

func readTagAttrs(z *html.Tokenizer) map[string]string {
	attrs := make(map[string]string, 4)
	for {
		k, v, more := z.TagAttr()
		if len(k) > 0 {
			attrs[strings.ToLower(string(k))] = strings.TrimSpace(string(v))
		}
		if !more {
			break
		}
	}
	return attrs
}

func isLikelyPDFHref(href, mimeType string) bool {
	if strings.Contains(strings.ToLower(mimeType), "application/pdf") {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(href))
	if lower == "" || strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "#") {
		return false
	}
	// Strip query/fragment when inspecting path suffix.
	pathPart := lower
	if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	return strings.HasSuffix(pathPart, ".pdf") ||
		strings.Contains(pathPart, "/pdf/") ||
		strings.Contains(pathPart, "stamppdf") ||
		strings.Contains(pathPart, "getpdf")
}

func resolveHTTPSURL(baseURL *url.URL, raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	resolved := parsed
	if baseURL != nil {
		resolved = baseURL.ResolveReference(parsed)
	}
	if !strings.EqualFold(resolved.Scheme, "https") || resolved.Hostname() == "" {
		return "", false
	}
	return resolved.String(), true
}
