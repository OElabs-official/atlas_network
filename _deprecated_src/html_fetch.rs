use std::fs;
use std::path::PathBuf;
use directories::ProjectDirs;

/// Chrome User-Agent string
pub const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

/// Firefox User-Agent string
pub const FIREFOX_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0";

/// Fetch timeout in seconds
pub const FETCH_TIMEOUT_SECS: u64 = 15;

/// Get the application cache directory path
fn get_cache_dir() -> Option<PathBuf> {
    let proj_dirs = ProjectDirs::from("org", "oelabs", "atlas_network")?;
    Some(proj_dirs.cache_dir().to_path_buf())
}

/// Extract domain from a URL string.
///
/// Examples:
/// - `"https://example.com/path"` → `Some("example.com")`
/// - `"http://192.168.1.1:3000/api"` → `Some("192.168.1.1")`
/// - `"https://sub.example.com"` → `Some("sub.example.com")`
pub fn extract_domain(url: &str) -> Option<String> {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    
    let authority = without_scheme
        .split('/')
        .next()?;
    
    let domain = authority
        .split(':')
        .next()?;
    
    if domain.is_empty() {
        return None;
    }
    
    Some(domain.to_string())
}

/// Validate URL and auto-prefix "https://" if no scheme.
///
/// Requires http or https scheme. Rejects other schemes.
pub fn normalize_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    
    if trimmed.is_empty() {
        return Err("URL is empty".to_string());
    }
    
    // Check if already has a scheme
    if let Some(remaining) = trimmed.strip_prefix("https://") {
        if !remaining.is_empty() {
            return Ok(format!("https://{}", remaining));
        }
    } else if let Some(remaining) = trimmed.strip_prefix("http://") {
        if !remaining.is_empty() {
            return Ok(format!("http://{}", remaining));
        }
    } else if trimmed.contains("://") {
        // Has a scheme but not http(s)
        return Err("Unsupported URL scheme. Only http:// and https:// are allowed.".to_string());
    }
    
    // No scheme — auto-prefix with https://
    Ok(format!("https://{}", trimmed))
}

/// Get the HTML cache save path: `{cache_dir}/html/{domain}.html`
pub fn cache_path(domain: &str) -> Option<PathBuf> {
    let base = get_cache_dir()?;
    let html_dir = base.join("html");
    fs::create_dir_all(&html_dir).ok()?;
    Some(html_dir.join(format!("{}.html", domain)))
}

/// Get the markdown cache save path: `{cache_dir}/html/{domain}.md`
pub fn cache_md_path(domain: &str) -> Option<PathBuf> {
    let base = get_cache_dir()?;
    let html_dir = base.join("html");
    fs::create_dir_all(&html_dir).ok()?;
    Some(html_dir.join(format!("{}.md", domain)))
}

/// Validate cookie string — non-empty means valid.
/// Returns `None` for empty strings after trim.
pub fn parse_cookies(cookie_str: &str) -> Option<String> {
    let trimmed = cookie_str.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Fetch URL with given options, return body + status code.
///
/// Uses reqwest with a 15-second timeout.
pub async fn fetch(url: &str, cookies: Option<&str>, ua: &str) -> Result<(u16, String), String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(FETCH_TIMEOUT_SECS))
        .user_agent(ua)
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))?;
    
    let mut request = client.get(url);
    
    if let Some(cookie_str) = cookies {
        request = request.header("Cookie", cookie_str);
    }
    
    let response = request
        .send()
        .await
        .map_err(|e| format!("Request failed: {}", e))?;
    
    let status = response.status().as_u16();
    
    let body = response
        .text()
        .await
        .map_err(|e| format!("Failed to read response body: {}", e))?;
    
    Ok((status, body))
}

/// Save HTML content to cache path.
pub async fn save_to_cache(domain: &str, content: &str) -> Result<(), String> {
    let path = cache_path(domain)
        .ok_or_else(|| "Could not determine cache directory".to_string())?;
    
    fs::write(&path, content)
        .map_err(|e| format!("Failed to save HTML to {}: {}", path.display(), e))?;
    
    Ok(())
}

/// Convert HTML to markdown using html-to-markdown-rs crate.
pub fn html_to_md(html: &str) -> Result<String, String> {
    html_to_markdown_rs::convert(html, None)
        .map(|r| r.content.unwrap_or_default())
        .map_err(|e| format!("Failed to convert HTML to markdown: {}", e))
}

/// Save markdown to cache path.
pub async fn save_md_to_cache(domain: &str, content: &str) -> Result<(), String> {
    let path = cache_md_path(domain)
        .ok_or_else(|| "Could not determine cache directory".to_string())?;
    
    fs::write(&path, content)
        .map_err(|e| format!("Failed to save markdown to {}: {}", path.display(), e))?;
    
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_domain_with_path() {
        assert_eq!(
            extract_domain("https://example.com/path"),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_extract_domain_with_port() {
        assert_eq!(
            extract_domain("http://localhost:8080/api"),
            Some("localhost".to_string())
        );
    }

    #[test]
    fn test_extract_domain_ip_address() {
        assert_eq!(
            extract_domain("http://192.168.1.1/test"),
            Some("192.168.1.1".to_string())
        );
    }

    #[test]
    fn test_extract_domain_subdomain() {
        assert_eq!(
            extract_domain("https://api.example.com"),
            Some("api.example.com".to_string())
        );
    }

    #[test]
    fn test_extract_domain_full_url() {
        assert_eq!(
            extract_domain("https://example.com:8080/path?q=1&v=2"),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_extract_domain_no_scheme() {
        assert_eq!(extract_domain("example.com/path"), None);
    }

    #[test]
    fn test_normalize_url_already_has_scheme() {
        assert_eq!(
            normalize_url("https://google.com"),
            Ok("https://google.com".to_string())
        );
    }

    #[test]
    fn test_normalize_url_no_scheme() {
        assert_eq!(
            normalize_url("google.com"),
            Ok("https://google.com".to_string())
        );
    }

    #[test]
    fn test_normalize_url_ftp_rejected() {
        assert!(normalize_url("ftp://evil.com").is_err());
    }

    #[test]
    fn test_normalize_url_empty_rejected() {
        assert!(normalize_url("").is_err());
    }

    #[test]
    fn test_normalize_url_whitespace() {
        assert!(normalize_url("  ").is_err());
    }

    #[test]
    fn test_parse_cookies_empty() {
        assert_eq!(parse_cookies(""), None);
    }

    #[test]
    fn test_parse_cookies_whitespace() {
        assert_eq!(parse_cookies("  "), None);
    }

    #[test]
    fn test_parse_cookies_valid() {
        let result = parse_cookies("sid=abc123; token=xyz");
        assert!(result.is_some());
        assert_eq!(result.unwrap(), "sid=abc123; token=xyz");
    }

    #[test]
    fn test_cache_path() {
        let path = cache_path("google.com");
        assert!(path.is_some());
        let path = path.unwrap();
        assert_eq!(path.file_name().unwrap(), "google.com.html");
        assert_eq!(path.parent().unwrap().file_name().unwrap(), "html");
    }

    #[test]
    fn test_cache_md_path() {
        let path = cache_md_path("google.com");
        assert!(path.is_some());
        let path = path.unwrap();
        assert_eq!(path.file_name().unwrap(), "google.com.md");
        assert_eq!(path.parent().unwrap().file_name().unwrap(), "html");
    }

    #[test]
    fn test_html_to_md_basic() {
        let result = html_to_md("<h1>Hello</h1>");
        assert!(result.is_ok());
        let md = result.unwrap();
        assert!(md.contains("Hello"));
    }

    #[test]
    fn test_html_to_md_empty() {
        let result = html_to_md("");
        assert!(result.is_ok());
    }
}
