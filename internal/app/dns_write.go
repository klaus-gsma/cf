package app

import "fmt"

func (a *App) previewDNSDelete(zoneID string, record map[string]any) error {
	_, err := fmt.Fprintf(a.out, "Dry run: would delete %s  zone=%s\n", dnsDeletionRecordDetails(record), zoneID)
	return err
}

func (a *App) previewDNSDeletes(planned []dnsDeletion) error {
	for _, item := range planned {
		if err := a.previewDNSDelete(item.zoneID, item.record); err != nil {
			return err
		}
	}
	return nil
}
