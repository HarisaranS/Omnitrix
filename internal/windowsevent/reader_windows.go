package windowsevent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

type eventAPI struct {
	close, query, next, seek, bookmark, update, render *syscall.LazyProc
}

var loadEventAPI = sync.OnceValues(func() (eventAPI, error) {
	var api eventAPI
	dir := make([]uint16, 32768)
	getDirectory := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	size, _, err := getDirectory.Call(uintptr(unsafe.Pointer(&dir[0])), uintptr(len(dir)))
	if size == 0 {
		return api, err
	}
	if size >= uintptr(len(dir)) {
		return api, errors.New("Windows system directory path exceeds buffer")
	}
	dll := syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(dir[:size]), "wevtapi.dll"))
	api = eventAPI{dll.NewProc("EvtClose"), dll.NewProc("EvtQuery"), dll.NewProc("EvtNext"),
		dll.NewProc("EvtSeek"), dll.NewProc("EvtCreateBookmark"), dll.NewProc("EvtUpdateBookmark"), dll.NewProc("EvtRender")}
	for _, proc := range []*syscall.LazyProc{api.close, api.query, api.next, api.seek, api.bookmark, api.update, api.render} {
		if err := proc.Find(); err != nil {
			return eventAPI{}, err
		}
	}
	return api, nil
})

const (
	queryChannelForward = 1 | 0x100
	seekBookmarkStrict  = 4 | 0x10000
	renderXML           = 1
	renderBookmark      = 2
	noMoreItems         = syscall.Errno(259)
	waitTimeout         = syscall.Errno(1460)
)

func (api eventAPI) nextEvent(query uintptr) (uintptr, error) {
	var item uintptr
	var count uint32
	ok, _, err := api.next.Call(query, 1, uintptr(unsafe.Pointer(&item)), 1000, 0, uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return 0, err
	}
	if count != 1 || item == 0 {
		return 0, errors.New("invalid Windows Event Log result")
	}
	return item, nil
}

func (api eventAPI) renderXMLField(handle uintptr, flag uintptr, limit int) (string, error) {
	buffer := make([]uint16, limit+1)
	var used, properties uint32
	ok, _, err := api.render.Call(0, handle, flag, uintptr(2*len(buffer)), uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
	if ok == 0 {
		return "", err
	}
	if used < 2 || used%2 != 0 || used > uint32(2*len(buffer)) {
		return "", errors.New("invalid Windows Event Log render size")
	}
	text := syscall.UTF16ToString(buffer[:used/2])
	if len(text) > limit {
		return "", errors.New("Windows Event Log record exceeds the configured format limit")
	}
	return text, nil
}

// ReadSecurity reads the local Security channel. Verify the bookmarked record
// itself before resuming because Windows can reuse record numbers after a clear.
func ReadSecurity(ctx context.Context, cursor Cursor, host string) ([]Observation, error) {
	api, err := loadEventAPI()
	if err != nil {
		return nil, fmt.Errorf("load Windows Event Log API: %w", err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	channel, _ := syscall.UTF16PtrFromString("Security")
	filter, _ := syscall.UTF16PtrFromString("*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4625]]")
	query, _, err := api.query.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(filter)), queryChannelForward)
	if query == 0 {
		return nil, fmt.Errorf("query Windows Security channel: %w", err)
	}
	defer api.close.Call(query)

	var previous *uint16
	if cursor.Bookmark != "" {
		previous, err = syscall.UTF16PtrFromString(cursor.Bookmark)
		if err != nil {
			return nil, errors.New("invalid persisted Windows bookmark")
		}
	}
	bookmark, _, err := api.bookmark.Call(uintptr(unsafe.Pointer(previous)))
	if bookmark == 0 {
		return nil, fmt.Errorf("create Windows bookmark: %w", err)
	}
	defer api.close.Call(bookmark)
	if previous != nil {
		ok, _, err := api.seek.Call(query, 0, bookmark, 0, seekBookmarkStrict)
		if ok == 0 {
			return nil, fmt.Errorf("Windows bookmark is unavailable; inspect log rollover or clear: %w", err)
		}
		item, err := api.nextEvent(query)
		if err != nil {
			return nil, fmt.Errorf("verify Windows bookmark: %w", err)
		}
		data, err := api.renderXMLField(item, renderXML, maxEventBytes)
		api.close.Call(item)
		if err != nil {
			return nil, fmt.Errorf("render bookmarked Windows event: %w", err)
		}
		event, err := normalizeXML(host, data)
		if err != nil || event.ID != cursor.EventID {
			return nil, errors.New("Windows bookmark points to a different event; inspect log rollover or clear")
		}
	}
	items := make([]Observation, 0, BatchSize)
	for range BatchSize {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		item, err := api.nextEvent(query)
		if errors.Is(err, noMoreItems) || errors.Is(err, waitTimeout) {
			return items, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read Windows Security event: %w", err)
		}
		data, err := api.renderXMLField(item, renderXML, maxEventBytes)
		if err != nil {
			api.close.Call(item)
			return nil, fmt.Errorf("render Windows Security event: %w", err)
		}
		ok, _, err := api.update.Call(bookmark, item)
		api.close.Call(item)
		if ok == 0 {
			return nil, fmt.Errorf("update Windows bookmark: %w", err)
		}
		next, err := api.renderXMLField(bookmark, renderBookmark, maxBookmarkBytes)
		if err != nil {
			return nil, fmt.Errorf("render Windows bookmark: %w", err)
		}
		items = append(items, Observation{XML: data, Bookmark: next})
	}
	return items, nil
}
