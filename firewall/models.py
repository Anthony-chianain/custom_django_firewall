from django.db import models

# Create your models here.

from django.core.cache import cache
import json

class FirewallRule(models.Model):
    """Dynamic firewall rule stored in database"""
    
    # Rule metadata
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    priority = models.IntegerField(default=100, help_text="Lower = Higher priority")
    enabled = models.BooleanField(default=True)
    
    # Time-based activation
    start_time = models.DateTimeField(null=True, blank=True)
    end_time = models.DateTimeField(null=True, blank=True)
    
    # Rate limiting (optional)
    rate_limit = models.IntegerField(default=0, help_text="Max requests per window")
    rate_window = models.IntegerField(default=60, help_text="Time window in seconds")
    
    # Action to take
    ACTION_CHOICES = [
        ('block', 'Block - Return 403'),
        ('drop', 'Drop - Silent discard'),
        ('log', 'Log Only'),
        ('throttle', 'Rate Limit'),
        ('redirect', 'Redirect to URL'),
        ('modify', 'Modify Request/Response'),
        ('captcha', 'Require CAPTCHA'),
    ]
    action = models.CharField(max_length=20, choices=ACTION_CHOICES)
    action_data = models.JSONField(default=dict, help_text="Extra action params")
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['priority', '-created_at']
        indexes = [
            models.Index(fields=['enabled', 'priority']),
            models.Index(fields=['start_time', 'end_time']),
        ]
    
    def evaluate(self, request_context):
        """Evaluate all conditions for this rule"""
        conditions = self.conditions.select_related('field')
        
        for condition in conditions:
            if not condition.matches(request_context):
                return False
        return True
    
    def execute_action(self, request, response=None):
        """Execute the rule's action"""
        if self.action == 'block':
            return self._block_action(request)
        elif self.action == 'drop':
            return self._drop_action(request)
        elif self.action == 'throttle':
            return self._throttle_action(request)
        elif self.action == 'redirect':
            return self._redirect_action(request)
        elif self.action == 'modify':
            return self._modify_action(request, response)
        return None
    
    def _block_action(self, request):
        from django.http import HttpResponseForbidden
        return HttpResponseForbidden(
            self.action_data.get('message', 'Access denied by firewall rule'),
            headers={'X-Firewall-Rule': self.name}
        )
    
    def _drop_action(self, request):
        # Silently drop - just return empty response
        from django.http import HttpResponse
        return HttpResponse(status=444, headers={'X-Firewall-Rule': self.name})
    
    def _throttle_action(self, request):
        from django.core.cache import cache
        key = f"throttle:{self.id}:{self._get_client_id(request)}"
        
        count = cache.get(key, 0)
        if count >= self.rate_limit:
            return self._block_action(request)
        
        cache.set(key, count + 1, self.rate_window)
        return None
    
    def _redirect_action(self, request):
        from django.http import HttpResponseRedirect
        url = self.action_data.get('redirect_url', '/blocked/')
        return HttpResponseRedirect(url)
    
    def _modify_action(self, request, response):
        # Modify request headers or response
        if self.action_data.get('add_header'):
            if response:
                for k, v in self.action_data['add_header'].items():
                    response[k] = v
        return None
    
    def _get_client_id(self, request):
        return request.META.get('HTTP_X_FORWARDED_FOR', request.META.get('REMOTE_ADDR'))


class RuleCondition(models.Model):
    """Individual condition for a rule"""
    
    rule = models.ForeignKey(FirewallRule, on_delete=models.CASCADE, related_name='conditions')
    
    CONDITION_TYPES = [
        ('ip_match', 'IP Address Match'),
        ('path_match', 'URL Path Match'),
        ('method_match', 'HTTP Method Match'),
        ('header_match', 'Header Match'),
        ('param_match', 'GET/POST Parameter Match'),
        ('body_match', 'Request Body Match'),
        ('user_agent', 'User Agent Match'),
        ('geo_location', 'Geo Location'),
        ('time_range', 'Time Range'),
        ('threat_score', 'Threat Score'),
        ('custom', 'Custom Function'),
    ]
    
    condition_type = models.CharField(max_length=20, choices=CONDITION_TYPES)
    operator = models.CharField(max_length=10, default='eq')
    value = models.TextField(help_text="JSON or string value")
    
    # For complex nested conditions
    logic_group = models.CharField(max_length=50, default='default')
    negate = models.BooleanField(default=False)
    
    def matches(self, context):
        """Evaluate this condition against request context"""
        result = False
        
        if self.condition_type == 'ip_match':
            result = self._match_ip(context.get('ip', ''))
        elif self.condition_type == 'path_match':
            result = self._match_pattern(context.get('path', ''))
        elif self.condition_type == 'method_match':
            result = context.get('method') == self.value
        elif self.condition_type == 'header_match':
            result = self._match_header(context)
        elif self.condition_type == 'param_match':
            result = self._match_param(context)
        elif self.condition_type == 'user_agent':
            result = self._match_pattern(context.get('user_agent', ''))
        elif self.condition_type == 'time_range':
            result = self._match_time()
        elif self.condition_type == 'custom':
            result = self._custom_matcher(context)
        
        return not result if self.negate else result
    
    def _match_ip(self, client_ip):
        """Support CIDR and single IPs"""
        import ipaddress
        try:
            if '/' in self.value:
                network = ipaddress.ip_network(self.value)
                return ipaddress.ip_address(client_ip) in network
            else:
                return client_ip == self.value
        except:
            return False
    
    def _match_pattern(self, text):
        """Support regex and wildcard patterns"""
        import re
        if self.operator == 'regex':
            return bool(re.search(self.value, text, re.IGNORECASE))
        elif self.operator == 'wildcard':
            pattern = self.value.replace('*', '.*')
            return bool(re.match(pattern, text, re.IGNORECASE))
        else:
            return text == self.value
    
    def _match_header(self, context):
        headers = context.get('headers', {})
        header_name, expected_value = self.value.split(':', 1)
        actual_value = headers.get(header_name.strip(), '')
        
        if self.operator == 'eq':
            return actual_value == expected_value.strip()
        elif self.operator == 'contains':
            return expected_value.strip() in actual_value
        return False
    
    def _match_param(self, context):
        params = {**context.get('get_params', {}), **context.get('post_params', {})}
        param_name, expected_value = self.value.split(':', 1)
        actual_value = params.get(param_name.strip(), '')
        
        return actual_value == expected_value.strip() if self.operator == 'eq' else expected_value.strip() in actual_value
    
    def _match_time(self):
        from django.utils import timezone
        now = timezone.now()
        start, end = self.value.split('|')
        # Parse time ranges like "09:00:00|17:00:00"
        return start <= now.strftime('%H:%M:%S') <= end
    
    def _custom_matcher(self, context):
        """Dynamically load custom matcher functions"""
        import importlib
        module_path, func_name = self.value.rsplit('.', 1)
        module = importlib.import_module(module_path)
        func = getattr(module, func_name)
        return func(context)
#