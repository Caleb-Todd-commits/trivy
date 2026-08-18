package report

import (
	"context"
	"io"

	"golang.org/x/xerrors"

	trivyReport "github.com/aquasecurity/trivy/pkg/report"
	"github.com/aquasecurity/trivy/pkg/types"
)

// TemplateWriter writes Kubernetes scan results using a custom template.
type TemplateWriter struct {
	Output     io.Writer
	Report     string
	Template   string
	AppVersion string
}

// Write writes the results in template format.
func (tw TemplateWriter) Write(ctx context.Context, report Report) error {
	var resources []Resource
	switch tw.Report {
	case AllReport:
		resources = report.Resources
	case SummaryReport:
		resources = report.consolidate().Findings
	default:
		return xerrors.Errorf(`report %q not supported. Use "summary" or "all"`, tw.Report)
	}

	var results types.Results
	for _, resource := range resources {
		results = append(results, resource.Results...)
	}

	writer, err := trivyReport.NewTemplateWriter(tw.Output, tw.Template, tw.AppVersion)
	if err != nil {
		return xerrors.Errorf("failed to initialize template writer: %w", err)
	}
	return writer.Write(ctx, types.Report{Results: results})
}
