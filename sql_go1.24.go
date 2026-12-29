//go:build !go1.27

package fidiba

import "database/sql/driver"

func (r *wRows) scanning() driver.Rows { return r }

func (r *replayedRows) scanning() driver.Rows { return r }
