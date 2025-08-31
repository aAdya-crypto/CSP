# WebSec Scanner Web UI

A modern, responsive web interface for the WebSec Scanner vulnerability scanner, built with Flask, Tailwind CSS, and modern JavaScript.

## Features

### 🎨 Modern Design
- **Responsive Layout**: Works seamlessly on desktop, tablet, and mobile devices
- **Tailwind CSS**: Utility-first CSS framework for consistent, beautiful styling
- **Font Awesome Icons**: Professional iconography throughout the interface
- **Smooth Animations**: CSS animations and transitions for enhanced user experience

### 📊 Dashboard
- **Real-time Statistics**: Live counters and metrics for scan activities
- **Interactive Charts**: Chart.js-powered visualizations for vulnerability distribution and scan activity
- **Recent Scans**: Quick access to latest scan results with status indicators
- **Top Vulnerabilities**: Summary of most common security issues found

### 🔍 Scan Management
- **Comprehensive Configuration**: Detailed form with all scanner options
- **Real-time Progress**: Live progress tracking with estimated completion time
- **Ethical Warnings**: Prominent ethical use guidelines and legal disclaimers
- **Smart Validation**: Form validation and error handling

### 📋 Results Analysis
- **Advanced Filtering**: Search, filter, and sort findings by multiple criteria
- **Detailed Views**: Comprehensive vulnerability information with evidence
- **Export Options**: Multiple report formats (JSON, HTML, CSV)
- **Interactive Modals**: Detailed vulnerability information in popup modals

### ⚙️ Configuration Management
- **Tabbed Interface**: Organized configuration sections for different aspects
- **Preset Configurations**: Quick setup with predefined scan profiles
- **Auto-save**: Automatic configuration saving with local storage
- **Import/Export**: Load and save configuration files

### 🚀 Enhanced User Experience
- **Mobile-First Design**: Optimized for all device sizes
- **Keyboard Navigation**: Full keyboard support and accessibility
- **Loading States**: Clear feedback during operations
- **Error Handling**: User-friendly error messages and recovery options

## Technology Stack

- **Backend**: Flask (Python web framework)
- **Frontend**: HTML5, Tailwind CSS, JavaScript (ES6+)
- **Charts**: Chart.js for data visualization
- **Icons**: Font Awesome icon library
- **Animations**: CSS animations with Intersection Observer API

## Getting Started

### Prerequisites
- Python 3.11+
- Flask and required dependencies
- Modern web browser with JavaScript enabled

### Installation
1. Install the WebSec Scanner package
2. Navigate to the `webui` directory
3. Run the Flask application:
   ```bash
   python app.py
   ```
4. Open your browser to `http://localhost:5000`

### Usage

#### Dashboard
- View scan statistics and recent activity
- Monitor vulnerability trends
- Quick access to common actions

#### Start a Scan
1. Navigate to the Scan page
2. Configure scan parameters
3. Review ethical guidelines
4. Start the scan and monitor progress
5. View results when complete

#### Configuration
1. Access the Configuration page
2. Use tabs to organize different settings
3. Choose from preset configurations
4. Save custom configurations
5. Import/export configuration files

#### Results Analysis
1. View scan results with filtering options
2. Click on findings for detailed information
3. Export results in various formats
4. Use search and filters to find specific issues

## File Structure

```
webui/
├── app.py                 # Flask application
├── templates/            # HTML templates
│   ├── base.html        # Base template with navigation
│   ├── index.html       # Home page
│   ├── scan.html        # Scan configuration
│   ├── dashboard.html   # Dashboard with charts
│   ├── results.html     # Scan results display
│   ├── config.html      # Configuration management
│   └── about.html       # About page
├── static/              # Static assets (CSS, JS, images)
└── README.md           # This file
```

## API Endpoints

### Core Endpoints
- `GET /` - Home page
- `GET /scan` - Scan configuration page
- `GET /dashboard` - Dashboard page
- `GET /config` - Configuration management
- `GET /about` - About page
- `GET /results/<scan_id>` - Scan results display

### API Endpoints
- `POST /api/scan` - Execute a new scan
- `GET /api/results/<scan_id>` - Get scan results
- `POST /api/config/save` - Save configuration
- `GET /api/export/<scan_id>` - Export results
- `DELETE /api/scan/<scan_id>` - Delete scan

## Customization

### Styling
- Modify Tailwind CSS classes in templates
- Add custom CSS in the base template
- Customize color schemes and themes

### Functionality
- Extend Flask routes in `app.py`
- Add new JavaScript functions
- Integrate additional vulnerability checks

### Templates
- Extend the base template for new pages
- Use Jinja2 templating for dynamic content
- Maintain consistent navigation and styling

## Browser Support

- **Chrome**: 90+
- **Firefox**: 88+
- **Safari**: 14+
- **Edge**: 90+

## Security Considerations

- **Ethical Use**: Only scan authorized systems
- **Input Validation**: All user inputs are validated
- **CSRF Protection**: Built-in CSRF protection
- **Secure Headers**: Security headers configured
- **Rate Limiting**: Built-in rate limiting for API endpoints

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is licensed under the same terms as the main WebSec Scanner project.

## Support

For issues and questions:
- Check the main project documentation
- Review the Flask application logs
- Ensure all dependencies are installed
- Verify browser compatibility

---

**Note**: This web UI is designed for security professionals conducting authorized security assessments. Always ensure you have proper authorization before scanning any systems.
