# DNS Configuration Helper

A web-based tool for validating DNS configurations for web hosting and Elastic Email setup.

## Features

- Check DNS A records for domains and subdomains
- Validate DNS records against expected IP addresses
- Support for multiple subdomains
- Real-time status display
- Visual validation results

## Usage

1. Open `index.html` in a web browser
2. Enter your domain name (e.g., example.com)
3. Optionally specify the expected IP address for validation
4. Add subdomains if needed (www is included by default)
5. Click "Check DNS Records" to validate

## Technical Details

- Pure HTML/CSS/JavaScript - no build process required
- Uses Google DNS over HTTPS (DoH) API for DNS lookups
- Responsive design

## Files

- `index.html` - Main interface
- `script.js` - DNS validation logic
- `styles.css` - Styling

## License

MIT
