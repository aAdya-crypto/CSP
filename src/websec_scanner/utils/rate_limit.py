"""Rate limiting utilities for WebSec Scanner."""

import time
from typing import Optional


class RateLimiter:
    """Simple rate limiter for controlling request frequency."""
    
    def __init__(self, requests_per_second: int = 5):
        """Initialize rate limiter.
        
        Args:
            requests_per_second: Maximum requests per second
        """
        self.requests_per_second = requests_per_second
        self.min_interval = 1.0 / requests_per_second
        self.last_request_time = 0.0
        self.request_count = 0
        self.window_start = time.time()
        self.window_size = 1.0  # 1 second window
    
    def wait_if_needed(self) -> None:
        """Wait if necessary to respect rate limit."""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.min_interval:
            sleep_time = self.min_interval - time_since_last
            time.sleep(sleep_time)
        
        self.last_request_time = time.time()
        self.request_count += 1
    
    def check_rate_limit(self) -> bool:
        """Check if request is allowed under current rate limit.
        
        Returns:
            True if request is allowed
        """
        current_time = time.time()
        
        # Reset window if needed
        if current_time - self.window_start >= self.window_size:
            self.window_start = current_time
            self.request_count = 0
        
        # Check if we're within the rate limit
        if self.request_count < self.requests_per_second:
            return True
        
        return False
    
    def get_wait_time(self) -> float:
        """Get time to wait before next request is allowed.
        
        Returns:
            Wait time in seconds
        """
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last >= self.min_interval:
            return 0.0
        
        return self.min_interval - time_since_last
    
    def get_stats(self) -> dict:
        """Get current rate limiting statistics.
        
        Returns:
            Dictionary with rate limiting stats
        """
        current_time = time.time()
        time_in_window = current_time - self.window_start
        
        return {
            'requests_per_second': self.requests_per_second,
            'requests_in_window': self.request_count,
            'time_in_window': time_in_window,
            'requests_remaining': max(0, self.requests_per_second - self.request_count),
            'next_request_allowed_in': self.get_wait_time()
        }


class AdaptiveRateLimiter(RateLimiter):
    """Adaptive rate limiter that adjusts based on server response."""
    
    def __init__(
        self,
        initial_requests_per_second: int = 5,
        min_requests_per_second: int = 1,
        max_requests_per_second: int = 20,
        backoff_factor: float = 0.5,
        recovery_factor: float = 1.1
    ):
        """Initialize adaptive rate limiter.
        
        Args:
            initial_requests_per_second: Starting requests per second
            min_requests_per_second: Minimum requests per second
            max_requests_per_second: Maximum requests per second
            backoff_factor: Factor to reduce rate on errors
            recovery_factor: Factor to increase rate on success
        """
        super().__init__(initial_requests_per_second)
        self.min_requests_per_second = min_requests_per_second
        self.max_requests_per_second = max_requests_per_second
        self.backoff_factor = backoff_factor
        self.recovery_factor = recovery_factor
        self.consecutive_errors = 0
        self.consecutive_successes = 0
    
    def on_error(self) -> None:
        """Handle error response by reducing rate."""
        self.consecutive_errors += 1
        self.consecutive_successes = 0
        
        # Reduce rate on consecutive errors
        if self.consecutive_errors >= 3:
            new_rate = self.requests_per_second * self.backoff_factor
            self.requests_per_second = max(self.min_requests_per_second, new_rate)
            self.min_interval = 1.0 / self.requests_per_second
    
    def on_success(self) -> None:
        """Handle successful response by potentially increasing rate."""
        self.consecutive_successes += 1
        self.consecutive_errors = 0
        
        # Increase rate on consecutive successes
        if self.consecutive_successes >= 5:
            new_rate = self.requests_per_second * self.recovery_factor
            self.requests_per_second = min(self.max_requests_per_second, new_rate)
            self.min_interval = 1.0 / self.requests_per_second
    
    def get_stats(self) -> dict:
        """Get current adaptive rate limiting statistics.
        
        Returns:
            Dictionary with adaptive rate limiting stats
        """
        base_stats = super().get_stats()
        base_stats.update({
            'consecutive_errors': self.consecutive_errors,
            'consecutive_successes': self.consecutive_successes,
            'min_requests_per_second': self.min_requests_per_second,
            'max_requests_per_second': self.max_requests_per_second
        })
        return base_stats


class TokenBucketRateLimiter:
    """Token bucket rate limiter for more sophisticated rate limiting."""
    
    def __init__(self, tokens_per_second: int = 5, bucket_size: int = 10):
        """Initialize token bucket rate limiter.
        
        Args:
            tokens_per_second: Tokens added per second
            bucket_size: Maximum tokens in bucket
        """
        self.tokens_per_second = tokens_per_second
        self.bucket_size = bucket_size
        self.tokens = bucket_size
        self.last_refill = time.time()
    
    def consume_token(self) -> bool:
        """Consume a token if available.
        
        Returns:
            True if token was consumed
        """
        self._refill_tokens()
        
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        
        return False
    
    def wait_for_token(self) -> None:
        """Wait until a token is available."""
        while not self.consume_token():
            time.sleep(0.1)
            self._refill_tokens()
    
    def _refill_tokens(self) -> None:
        """Refill tokens based on time passed."""
        current_time = time.time()
        time_passed = current_time - self.last_refill
        
        if time_passed >= 1.0:
            tokens_to_add = int(time_passed * self.tokens_per_second)
            self.tokens = min(self.bucket_size, self.tokens + tokens_to_add)
            self.last_refill = current_time
    
    def get_stats(self) -> dict:
        """Get current token bucket statistics.
        
        Returns:
            Dictionary with token bucket stats
        """
        return {
            'tokens_per_second': self.tokens_per_second,
            'bucket_size': self.bucket_size,
            'current_tokens': self.tokens,
            'tokens_available': self.tokens > 0
        }


def create_rate_limiter(
    rate_limit_type: str = "simple",
    requests_per_second: int = 5,
    **kwargs
) -> RateLimiter:
    """Create a rate limiter of the specified type.
    
    Args:
        rate_limit_type: Type of rate limiter (simple, adaptive, token_bucket)
        requests_per_second: Requests per second limit
        **kwargs: Additional arguments for specific rate limiter types
        
    Returns:
        Rate limiter instance
    """
    if rate_limit_type == "simple":
        return RateLimiter(requests_per_second)
    elif rate_limit_type == "adaptive":
        return AdaptiveRateLimiter(requests_per_second, **kwargs)
    elif rate_limit_type == "token_bucket":
        bucket_size = kwargs.get('bucket_size', requests_per_second * 2)
        return TokenBucketRateLimiter(requests_per_second, bucket_size)
    else:
        raise ValueError(f"Unknown rate limiter type: {rate_limit_type}")


def sleep_for_rate_limit(requests_per_second: int) -> None:
    """Simple function to sleep for rate limiting.
    
    Args:
        requests_per_second: Maximum requests per second
    """
    time.sleep(1.0 / requests_per_second)
