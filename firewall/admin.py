from django.contrib import admin
from .models import FirewallRule, RuleCondition
# Register your models here.


class FirewallRuleAdmin(admin.ModelAdmin):
    list_display = ['name', 'description', 'priority', 'start_time', 'end_time', 'rate_limit', 'rate_window', 'action', 'action_data', 'created_at', 'updated_at']

    search_fields = ['name', ]

admin.site.register(FirewallRule, FirewallRuleAdmin)


class RuleConditionAdmin(admin.ModelAdmin):
    list_display = ['rule', 'condition_type', 'operator', 'value', 'logic_group', 'negate']

    search_fields = ['rule', 'condition_type']

admin.site.register(RuleCondition, RuleConditionAdmin)


