package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	_ "github.com/mattn/go-sqlite3"
)

// Config holds application configuration
type Config struct {
	APIKey      string
	DBPath      string
	MaxUpload   int
	SessionTimeout int
}

// Global config with hardcoded credentials - SECURITY BUG
var config = Config{
	APIKey:      "sk-1234567890abcdef", // Hardcoded API key
	DBPath:      "./data.db",
	MaxUpload:   10 * 1024 * 1024,
	SessionTimeout: 3600,
}

type User struct {
	ID       int
	Username string
	Email    string
	Password string
}

func main() {
	r := gin.Default()

	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "Welcome to buggy-sandbox API",
			"version": "1.0.0",
		})
	})

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	// User endpoints
	r.POST("/users", createUser)
	r.GET("/users", listUsers)
	r.GET("/users/:id", getUser)
	r.DELETE("/users/:id", deleteUser)

	// File upload endpoint
	r.POST("/upload", uploadFile)

	r.Run(":8080")
}

// createUser - SQL Injection vulnerability
func createUser(c *gin.Context) {
	username := c.PostForm("username")
	email := c.PostForm("email")
	password := c.PostForm("password")

	// SQL Injection: directly concatenating user input
	query := fmt.Sprintf("INSERT INTO users (username, email, password) VALUES ('%s', '%s', '%s')", username, email, password)

	db, err := sql.Open("sqlite3", config.DBPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer db.Close()

	_, err = db.Exec(query)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"message": "User created"})
}

// listUsers - No input validation, potential DoS
func listUsers(c *gin.Context) {
	limit := c.DefaultQuery("limit", "100")

	db, err := sql.Open("sqlite3", config.DBPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// BUG: forgot to close database connection - resource leak

	query := fmt.Sprintf("SELECT id, username, email FROM users LIMIT %s", limit)
	rows, err := db.Query(query)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email); err != nil {
			// BUG: ignoring error
			continue
		}
		users = append(users, u)
	}

	c.JSON(http.StatusOK, users)
}

// getUser - No error handling for invalid ID
func getUser(c *gin.Context) {
	id := c.Param("id")

	db, err := sql.Open("sqlite3", config.DBPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer db.Close()

	var u User
	// BUG: ignoring error when scanning
	err = db.QueryRow("SELECT id, username, email, password FROM users WHERE id = ?", id).Scan(&u.ID, &u.Username, &u.Email, &u.Password)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	// BUG: exposing password in response
	c.JSON(http.StatusOK, u)
}

// deleteUser - Race condition potential
func deleteUser(c *gin.Context) {
	id := c.Param("id")

	db, err := sql.Open("sqlite3", config.DBPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer db.Close()

	// Check if user exists
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM users WHERE id = ?", id).Scan(&count)
	if err != nil {
		// BUG: swallowing error
		count = 0
	}

	if count == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	// BUG: no transaction, potential race condition
	_, err = db.Exec("DELETE FROM users WHERE id = ?", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "User deleted"})
}

// uploadFile - Path traversal vulnerability
func uploadFile(c *gin.Context) {
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer file.Close()

	// BUG: using user-provided filename without validation - path traversal
	filename := header.Filename
	out, err := os.Create("./uploads/" + filename)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer out.Close()

	_, err = io.Copy(out, file)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// BUG: no size limit check
	if header.Size > int64(config.MaxUpload) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "File too large"})
		return
	}

	// BUG: timing attack vulnerability in response
	time.Sleep(time.Millisecond * 10)

	c.JSON(http.StatusOK, gin.H{"filename": filename})
}

// BUG: global state mutation
func updateConfig(key string, value int) {
	switch key {
	case "api_key":
		config.APIKey = fmt.Sprintf("%d", value)
	case "max_upload":
		// BUG: no validation, arbitrary value can be set
		config.MaxUpload = value
	}
}

// BUG: exposing internal config via API
func getConfig(c *gin.Context) {
	c.JSON(http.StatusOK, config)
}

// BUG: JSON serialization vulnerability
func logRequest(c *gin.Context) {
	body, _ := json.Marshal(c.Request.Body)
	// BUG: writing potentially sensitive data to log
	fmt.Println(string(body))
}
