require 'fileutils'
require 'json'
require 'open3'
require 'rbconfig'
require 'tmpdir'

CHECKER = File.expand_path('check_action_release_age.rb', __dir__)
ACTION = 'astral-sh/setup-uv'.freeze
SHA = '1db35dd8eee11c5894872e0b383ae6c406cf738d'.freeze
TAG = 'v10.4.0'.freeze
PUBLISHED = '2026-11-20T14:06:19Z'.freeze
TOO_YOUNG = '2026-11-27T14:06:18Z'.freeze
ELIGIBLE = '2026-11-27T14:06:19Z'.freeze
ADVISORY = 'CVE-2026-12345'.freeze

def git(*args)
  output, status = Open3.capture2('git', *args)
  raise "git #{args.join(' ')} failed" unless status.success?

  output.strip
end

def commit
  git('add', '.github')
  git('commit', '-qm', 'Fixture')
  git('rev-parse', 'HEAD')
end

def workflow(sha)
  File.write('.github/workflows/test.yaml', <<~YAML)
    jobs:
      formula:
        steps:
          - uses: '#{ACTION}@#{sha}' # ratchet:#{ACTION}@#{TAG}
  YAML
end

def exception(sha)
  approval = {action: ACTION, sha: sha, advisory: ADVISORY}
  File.write('.github/action_security_exceptions.json', JSON.generate([approval]))
end

def check(label, base, candidate, as_of, expected_exit, expected_message, **env)
  output, status = Open3.capture2e(
    env.transform_keys(&:to_s), RbConfig.ruby, CHECKER, base, candidate, as_of
  )
  unless status.exitstatus == expected_exit && output.include?(expected_message)
    raise "#{label}: expected exit #{expected_exit} and #{expected_message.inspect}, got #{status.exitstatus}:\n#{output}"
  end

  puts "#{label}: exit #{status.exitstatus} (#{output.lines.first.strip})"
end

Dir.mktmpdir('action-release-age-') do |root|
  Dir.chdir(root) do
    FileUtils.mkdir_p('.github/workflows')
    FileUtils.mkdir_p('bin')
    File.write('bin/gh', <<~SH)
      #!/bin/sh
      case "$2" in
        repos/#{ACTION}/releases/tags/#{TAG})
          [ -z "${MISSING_RELEASE-}" ] || exit 1
          echo '{"tag_name":"#{TAG}","draft":false,"prerelease":false,"published_at":"#{PUBLISHED}"}' ;;
        repos/#{ACTION}/commits/refs%2Ftags%2F#{TAG})
          printf '{"sha":"%s"}\n' "${TAG_SHA:-#{SHA}}" ;;
        *) echo "Unexpected GitHub API request: $*" >&2; exit 1 ;;
      esac
    SH
    File.chmod(0o755, 'bin/gh')
    ENV['PATH'] = "#{root}/bin:#{ENV.fetch('PATH')}"

    git('init', '-q')
    git('config', 'user.name', 'Fixture')
    git('config', 'user.email', 'fixture@example.com')
    workflow('a' * 40)
    base = commit

    workflow(SHA)
    exception(SHA)
    candidate = commit

    check('unchanged pin needs no lookup', base, base, TOO_YOUNG, 0, 'check passed', MISSING_RELEASE: '1')
    check('young pin and PR-only exception', base, candidate, TOO_YOUNG, 1, "rerun checks at or after #{ELIGIBLE}")
    check('seven days elapsed', base, candidate, ELIGIBLE, 0, "#{TAG} eligible")
    check('mismatched tag', base, candidate, ELIGIBLE, 1, "expected #{SHA}", TAG_SHA: 'b' * 40)
    check('missing release', base, candidate, ELIGIBLE, 1, 'Action release age check refused', MISSING_RELEASE: '1')

    git('checkout', '-q', '--detach', base)
    exception('b' * 40)
    wrong_approval = commit
    exception(SHA)
    approved = commit

    check('different SHA stays blocked', wrong_approval, candidate, TOO_YOUNG, 1, 'too young to run')
    check('reviewed security exception', approved, candidate, TOO_YOUNG, 0, "reviewed #{ADVISORY} exception")
    check('exception still verifies release provenance', approved, candidate, TOO_YOUNG, 1, "expected #{SHA}", TAG_SHA: 'b' * 40)
  end
end
