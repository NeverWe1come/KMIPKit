//! Tiny CSV reader and writer (RFC 4180 subset) for the `spec/` tables.
//!
//! Fields containing a comma, a quote or a line break are quoted, with quotes
//! doubled. The first line is a header.

/// Serialises a header and rows.
pub fn write(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    write_row(&mut out, header.iter().copied());
    for row in rows {
        write_row(&mut out, row.iter().map(String::as_str));
    }
    out
}

fn write_row<'a>(out: &mut String, fields: impl Iterator<Item = &'a str>) {
    for (i, field) in fields.enumerate() {
        if i > 0 {
            out.push(',');
        }
        if field.contains([',', '"', '\n', '\r']) {
            out.push('"');
            out.push_str(&field.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(field);
        }
    }
    out.push('\n');
}

/// Parses CSV text, checks the header, and returns the data rows.
pub fn read(text: &str, expected_header: &[&str]) -> Result<Vec<Vec<String>>, String> {
    let mut rows = parse(text)?;
    if rows.is_empty() {
        return Err("empty file".into());
    }
    let header = rows.remove(0);
    if header != expected_header {
        return Err(format!(
            "expected header {expected_header:?}, found {header:?}"
        ));
    }
    for (i, row) in rows.iter().enumerate() {
        if row.len() != expected_header.len() {
            return Err(format!(
                "line {}: expected {} fields, found {}",
                i + 2,
                expected_header.len(),
                row.len()
            ));
        }
    }
    Ok(rows)
}

fn parse(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut line = 1;
    while let Some(c) = chars.next() {
        match (in_quotes, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            (true, '"') => in_quotes = false,
            (true, c) => {
                if c == '\n' {
                    line += 1;
                }
                field.push(c);
            }
            (false, '"') if field.is_empty() => in_quotes = true,
            (false, ',') => row.push(std::mem::take(&mut field)),
            (false, '\r') => {}
            (false, '\n') => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                line += 1;
            }
            (false, c) => field.push(c),
        }
    }
    if in_quotes {
        return Err(format!("line {line}: unterminated quoted field"));
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_quoted_fields() {
        let rows = vec![
            vec!["a, b".to_string(), "say \"hi\"".to_string()],
            vec!["plain".to_string(), String::new()],
        ];
        let text = write(&["x", "y"], &rows);
        assert_eq!(read(&text, &["x", "y"]).unwrap(), rows);
    }

    #[test]
    fn rejects_wrong_header_and_width() {
        assert!(read("x,y\n1,2\n", &["x", "z"]).is_err());
        assert!(read("x,y\n1\n", &["x", "y"]).is_err());
    }
}
