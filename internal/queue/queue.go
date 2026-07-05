package queue

import "the_almighty/internal/types"

var Jobs = make(chan types.Job, 256)
