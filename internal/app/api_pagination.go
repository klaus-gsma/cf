package app

import "strconv"

// Cloudflare endpoints may supply a cursor, page totals, or only a count of
// all matching records. A missing total is different from an explicit zero.
type apiPage struct {
	Success *bool  `json:"success"`
	Result  []any  `json:"result"`
	Cursor  string `json:"cursor"`
	Info    struct {
		Page       *int   `json:"page"`
		PerPage    *int   `json:"per_page"`
		Count      *int   `json:"count"`
		TotalCount *int   `json:"total_count"`
		TotalPages *int   `json:"total_pages"`
		Cursor     string `json:"cursor"`
		Cursors    struct {
			After string `json:"after"`
		} `json:"cursors"`
	} `json:"result_info"`
}

func (page *apiPage) nextCursor() string {
	if page.Info.Cursor != "" {
		return page.Info.Cursor
	}
	if page.Info.Cursors.After != "" {
		return page.Info.Cursors.After
	}
	return page.Cursor
}

type apiPagination struct {
	cursors    map[string]bool
	totalCount *int
	totalPages *int
	perPage    *int
}

// Keep the original query intact and only add a continuation parameter after
// verifying the page. No output is published until all pages have succeeded.
func (p *apiPagination) next(base string, page *apiPage, number, fetched int) (string, error) {
	info := page.Info
	size := len(page.Result)
	if info.Count != nil && *info.Count != size {
		return "", failf("Cloudflare returned an inconsistent pagination count.")
	}
	if info.TotalCount != nil {
		if p.totalCount != nil && *p.totalCount != *info.TotalCount {
			return "", failf("Cloudflare changed total_count during pagination.")
		}
		p.totalCount = info.TotalCount
	}
	if p.totalCount != nil && fetched > *p.totalCount {
		return "", failf("Cloudflare returned more results than total_count.")
	}

	// Cursor pages can be empty and still carry a continuation token. Never
	// fall back to page numbers after following a cursor.
	if cursor := page.nextCursor(); cursor != "" {
		if p.cursors == nil {
			if number != 1 {
				return "", failf("Cloudflare switched from page numbers to cursors during pagination.")
			}
			p.cursors = make(map[string]bool)
		}
		if p.cursors[cursor] {
			return "", failf("Cloudflare repeated a pagination cursor.")
		}
		p.cursors[cursor] = true
		return appendQuery(base, "cursor", cursor), nil
	}
	if p.cursors != nil {
		if p.totalCount != nil && fetched != *p.totalCount {
			return "", failf("Cloudflare ended cursor pagination before returning all results.")
		}
		return "", nil
	}
	return p.nextPageNumber(base, page, number, fetched)
}

func (p *apiPagination) nextPageNumber(base string, page *apiPage, number, fetched int) (string, error) {
	info := page.Info
	size := len(page.Result)
	if info.Page != nil && *info.Page != number {
		return "", failf("Cloudflare returned an unexpected page number.")
	}
	if info.PerPage != nil {
		if *info.PerPage <= 0 || p.perPage != nil && *p.perPage != *info.PerPage {
			return "", failf("Cloudflare returned an invalid or changing page size.")
		}
		p.perPage = info.PerPage
	}
	if p.perPage != nil && size > *p.perPage {
		return "", failf("Cloudflare returned more results than per_page.")
	}
	if info.TotalPages != nil {
		if p.totalPages != nil && *p.totalPages != *info.TotalPages {
			return "", failf("Cloudflare changed total_pages during pagination.")
		}
		p.totalPages = info.TotalPages
	}
	more := false
	if p.totalPages != nil {
		emptyListing := number == 1 && *p.totalPages == 0 && size == 0
		if number > *p.totalPages && !emptyListing {
			return "", failf("Cloudflare returned an invalid page total.")
		}
		more = number < *p.totalPages
	}
	if p.totalCount != nil {
		if p.totalPages != nil && more != (fetched < *p.totalCount) {
			return "", failf("Cloudflare returned inconsistent pagination totals.")
		}
		more = fetched < *p.totalCount
	}
	if !more {
		return "", nil
	}
	if size == 0 {
		return "", failf("Cloudflare returned an empty page before the end of the listing.")
	}
	return appendQuery(base, "page", strconv.Itoa(number+1)), nil
}
