package com.yubi.auditor.web;

import com.yubi.auditor.engine.CallSession.SessionHaltedException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.List;
import java.util.Map;

@RestControllerAdvice
public class ApiExceptionHandler {

    public static final class ApiStatusException extends RuntimeException {
        private final HttpStatus status;

        public ApiStatusException(HttpStatus status, String message) {
            super(message);
            this.status = status;
        }

        public HttpStatus status() {
            return status;
        }
    }

    @ExceptionHandler(ApiStatusException.class)
    public ResponseEntity<Map<String, Object>> handleApiStatus(ApiStatusException ex) {
        return ResponseEntity.status(ex.status()).body(Map.of("detail", ex.getMessage()));
    }

    @ExceptionHandler(SessionHaltedException.class)
    public ResponseEntity<Map<String, Object>> handleHalted(SessionHaltedException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("detail", ex.getMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        List<Map<String, String>> errs = ex.getBindingResult().getFieldErrors().stream()
                .map(fe -> Map.of("field", fe.getField(), "msg", String.valueOf(fe.getDefaultMessage())))
                .toList();
        if (errs.isEmpty()) {
            String msg = ex.getBindingResult().getAllErrors().stream()
                    .findFirst()
                    .map(oe -> String.valueOf(oe.getDefaultMessage()))
                    .orElse("validation error");
            return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(Map.of("detail", msg));
        }
        return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(Map.of("detail", errs));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleBadJson(HttpMessageNotReadableException ex) {
        Throwable cause = ex.getMostSpecificCause();
        String msg = cause != null ? cause.getMessage() : ex.getMessage();
        return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY)
                .body(Map.of("detail", msg == null ? "invalid JSON payload" : msg));
    }
}
