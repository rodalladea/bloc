"""Live HTTPS application-administration flow with synthetic data."""
import os
import re
import subprocess
from playwright.sync_api import sync_playwright, expect

origin = os.environ['BLOC_TEST_ORIGIN']
with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=True, executable_path=os.environ.get('BLOC_BROWSER_EXECUTABLE', pw.chromium.executable_path), args=['--no-proxy-server', '--host-resolver-rules=MAP bloc.example.test 127.0.0.1', '--ignore-certificate-errors-spki-list=' + os.environ['BLOC_TEST_SPKI']])
    page = browser.new_page(viewport={'width': 1280, 'height': 1000})
    code = subprocess.run([os.environ['BLOC_TEST_BINARY'], 'admin', 'setup-code'], check=True, capture_output=True, text=True).stdout.splitlines()[0][5:]
    page.goto(origin + '/admin/setup')
    for name, value in {'code': code, 'email': 'Owner@example.test', 'password': 'a synthetic password', 'password_confirmation': 'a synthetic password'}.items():
        page.locator(f'[name="{name}"]').fill(value)
    page.get_by_role('button', name='Create administrator', exact=True).click()
    page.wait_for_url(origin + '/admin/login')
    page.locator('[name=email]').fill('Owner@example.test')
    page.locator('[name=password]').fill('a synthetic password')
    page.get_by_role('button', name='Sign in', exact=True).click()
    page.wait_for_url(origin + '/admin/realms')
    page.goto(origin + '/admin/realms/new')
    page.locator('[name=name]').fill('Acme')
    page.get_by_role('button', name='Create realm', exact=True).click()
    page.wait_for_url(re.compile(r'/admin/realms/[0-9a-f-]{36}$'))
    realm = page.url
    page.get_by_role('link', name='Applications', exact=True).click()
    expect(page.get_by_role('heading', name='No applications yet')).to_be_visible()
    page.get_by_role('link', name='Register application', exact=True).click()
    expect(page.get_by_role('heading', name='Register application')).to_be_visible()
    page.get_by_label('Application name').fill('Reference Portal')
    page.get_by_label('HTTPS redirect URIs').fill('https://rp.example.test/callback')
    page.get_by_role('button', name='Save application', exact=True).click()
    expect(page.locator('#client-secret')).to_be_visible()
    secret = page.locator('#client-secret').inner_text()
    page.get_by_role('link', name='Continue to settings').click()
    expect(page.locator('body')).not_to_contain_text(secret)
    expect(page.get_by_label('Account identifier')).to_be_checked()
    expect(page.get_by_label('Display name')).not_to_be_checked()
    expect(page.get_by_label('Email address')).not_to_be_checked()
    expect(page.get_by_label('Enable sign-in')).not_to_be_checked()
    for width in (1280, 390):
        page.set_viewport_size({'width': width, 'height': 1000})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), page.evaluate('Array.from(document.querySelectorAll("*"), e => ({tag:e.tagName, cls:e.className, right:e.getBoundingClientRect().right, width:e.getBoundingClientRect().width})).filter(x => x.right > innerWidth + 1)')
        groups = page.locator('form.application-settings > section')
        expect(groups).to_have_count(3)
        assert groups.nth(0).bounding_box()['y'] < groups.nth(1).bounding_box()['y'] < groups.nth(2).bounding_box()['y']
    page.get_by_label('Enable sign-in').check()
    page.get_by_role('button', name='Save application', exact=True).click()
    page.get_by_label('Approval').select_option('admin')
    page.get_by_role('button', name='Save application', exact=True).click()
    expect(page.get_by_role('heading', name='Confirm application change')).to_be_visible()
    expect(page.locator('main')).to_contain_text('Reference Portal')
    page.get_by_role('link', name='Cancel', exact=True).click()
    expect(page.get_by_label('Approval')).to_have_value('user')
    expect(page.get_by_label('Enable sign-in')).to_be_checked()
    page.goto(realm + '/applications')
    expect(page.locator('.application-row')).to_contain_text('Reference Portal')
    expect(page.locator('.application-row')).to_contain_text('Enabled')
    browser.close()
