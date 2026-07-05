package main

import (
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"the_almighty/internal/queue"
	"the_almighty/internal/recon"
	"the_almighty/internal/storage"
)

func main() {
	// Ensure common Go binary path is in PATH
	if home, err := os.UserHomeDir(); err == nil {
		goBin := home + "/go/bin"
		path := os.Getenv("PATH")
		if !strings.Contains(path, goBin) {
			os.Setenv("PATH", goBin+":"+path)
		}
	}

	if err := storage.Initialize("results.db"); err != nil {
		log.Fatal("failed to initialize sqlite:", err)
	}
	defer storage.Close()

	log.Println("recon-engine worker — waiting for jobs")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for job := range queue.Jobs {
			log.Printf("processing job %s (%s) on %s", job.ID, job.Type, job.Target)
			recon.Run(job)
		}
	}()
	<-stop
	log.Println("shutting down")
}
