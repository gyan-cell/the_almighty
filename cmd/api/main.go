package main

import (
	"fmt"
	"log"
	"runtime"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/queue"
	"the_almighty/internal/recon"
	"the_almighty/internal/storage"
	"the_almighty/internal/types"
	"the_almighty/web"
)

func startWorkers(n int) {
	for i := 0; i < n; i++ {
		go func(id int) {
			logger.Info("worker %d ready", id)
			for job := range queue.Jobs {
				recon.Run(job)
			}
		}(i)
	}
}

func main() {
	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}

	if err := storage.Initialize("results.db"); err != nil {
		log.Fatal("failed to initialize sqlite:", err)
	}
	defer storage.Close()

	startWorkers(workers)

	// Start the continuous monitoring loop — enqueues scheduled scans automatically.
	storage.RunMonitorLoop(func(target, jobType string) (string, error) {
		job := types.Job{
			ID:     fmt.Sprintf("mon-%d", time.Now().UnixNano()),
			Target: target,
			Type:   jobType,
		}
		storage.Global.Create(job)
		select {
		case queue.Jobs <- job:
		default:
			return "", fmt.Errorf("queue full")
		}
		return job.ID, nil
	})

	log.Printf("recon-engine  workers=%d  addr=:8082", workers)
	if err := web.Start(":8082"); err != nil {
		log.Fatal(err)
	}
}
