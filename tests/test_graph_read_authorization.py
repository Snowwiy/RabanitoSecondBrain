"""N1: real source handles/reads, not merely empty response assertions."""
from __future__ import annotations

import copy
import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from rabanito import source_files
from rabanito.changes import recent_document_changes
from rabanito.config import Settings
from rabanito.db import Database
from rabanito.indexer import index_all
from rabanito.knowledge_graph import graph_neighbors, graph_page, sync_graph
from rabanito.knowledge_graph import query
from rabanito.search import stats, get_document, search_documents
from rabanito.server import RabanitoHandler, ThreadingHTTPServer
from rabanito.utils import path_key
from rabanito.visibility import register_project_visibility

ROOT = Path(__file__).resolve().parents[1]


class SourceReads:
    """Wrap the real native opener; do not stub out its identity/ACL checks."""
    def __init__(self):
        self.opens, self.reads, self.bytes = Counter(), Counter(), Counter()

    @contextmanager
    def observe(self):
        original = source_files._native_open
        counters = self
        class Stream:
            def __init__(self, stream, key): self.stream, self.key = stream, key
            def __getattr__(self, name): return getattr(self.stream, name)
            def read(self, *args, **kwargs):
                result = self.stream.read(*args, **kwargs)
                counters.reads[self.key] += 1
                counters.bytes[self.key] += len(result)
                return result
        @contextmanager
        def native(path):
            key = path_key(path)
            counters.opens[key] += 1
            with original(path) as stream:
                yield Stream(stream, key)
        with patch.object(source_files, '_native_open', native):
            yield self


class GraphReadAuthorizationTests(unittest.TestCase):
    def setUp(self):
        parent = ROOT / 'tests/.test-temp'
        parent.mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='graph-read-auth-', dir=parent)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for folder in ('vault/private', 'knowledge/decisions/environments/testbox', 'projects/Project', 'extra', 'replacement'):
            (self.root / folder).mkdir(parents=True, exist_ok=True)
        self.settings = Settings(self.root, {
            'vault_root':'vault', 'knowledge_dir':'knowledge', 'projects_root':'projects',
            'data_dir':'data', 'database_path':'data/index.db',
            'additional_sources':[{'kind':'research','path':str(self.root / 'extra')}],
            'source_policy':{kind:{'extensions':['.md']} for kind in ('obsidian','internal','projects','research')},
        })
        self.secret = self.root / 'vault/private/Secret.md'
        self.allowed = self.root / 'knowledge/Anchor.md'
        self.public = self.root / 'vault/Public.md'
        self.extra = self.root / 'extra/Extra.md'
        self.environment = self.root / 'knowledge/decisions/environments/testbox/Note.md'
        self.project = self.root / 'projects/Project'
        for path, text in ((self.secret,'# RevokedFixture\n' + 'Synthetic note. '*40),
                           (self.public,'# PublicFixture\n[[Secret]]\n'),
                           (self.allowed,'# AuthorizedFixture\nReadable synthetic evidence.\n'),
                           (self.extra,'# ExtraFixture\nAdditional synthetic evidence.\n'),
                           (self.environment,'# EnvironmentFixture\nSynthetic environment memory.\n'),
                           (self.project / 'README.md','# ProjectFixture\nDocumented synthetic architecture.\n')):
            path.write_text(text, encoding='utf-8')
        self.assertEqual(index_all(self.settings)['status'], 'ok')
        self.assertEqual(sync_graph(self.settings, max_inputs=1000)['status'], 'ok')
        with Database(self.settings.database_path, query_only=True) as db:
            self.rows = [dict(r) for r in db.query('SELECT document_id,absolute_path,source_kind,project_root_path FROM documents')]
        self.ids = {path_key(r['absolute_path']):r['document_id'] for r in self.rows}
        with query._PROOF_LOCK: query._CLEAN_PROOFS.clear()
        self.addCleanup(self.clear_proof)

    def clear_proof(self):
        with query._PROOF_LOCK: query._CLEAN_PROOFS.clear()

    def revoke(self, mode):
        if mode == 'name':
            self.settings.raw['source_policy']['obsidian']['exclude_names'] = ['Secret.md']
            return {path_key(self.secret)}
        if mode == 'directory':
            self.settings.raw['source_policy']['obsidian']['exclude_dirs'] = ['private']
            return {path_key(self.secret)}
        if mode == 'extension':
            self.settings.raw['source_policy']['obsidian']['extensions'] = ['.rst']
            return {path_key(self.secret), path_key(self.public)}
        if mode == 'disabled':
            self.settings.raw['additional_sources'][0]['enabled'] = False
            return {path_key(self.extra)}
        if mode == 'environment':
            self.settings.raw['excluded_memory_contexts'] = ['testbox']
            return {path_key(self.environment)}
        if mode == 'upstream':
            self.settings.raw['source_policy']['projects']['exclude_names'] = ['README.md']
            return {path_key(r['absolute_path']) for r in self.rows if r['project_root_path']}
        if mode == 'root':
            self.settings.raw['vault_root'] = 'replacement'
            return {path_key(self.secret), path_key(self.public)}
        if mode == 'project':
            self.settings.raw['excluded_projects'] = ['Project']
            return {path_key(r['absolute_path']) for r in self.rows if r['project_root_path']}
        if mode == 'project-root':
            self.settings.raw['projects_root'] = 'replacement'
            return {path_key(r['absolute_path']) for r in self.rows if r['project_root_path']}
        if mode == 'inactive':
            with Database(self.settings.database_path) as db:
                db.execute("UPDATE documents SET status='deleted' WHERE document_id=?", (self.ids[path_key(self.secret)],))
            return {path_key(self.secret)}
        raise AssertionError('unknown fixture mode')

    def assert_no_access(self, counters, forbidden):
        self.assertEqual({p:counters.opens[p] for p in forbidden if counters.opens[p]}, {}, 'revoked source handle opened')
        self.assertEqual(sum(counters.reads[p] for p in forbidden), 0, 'revoked source read called')
        self.assertEqual(sum(counters.bytes[p] for p in forbidden), 0, 'revoked source bytes consumed')

    def exercise(self, mode, warm=False, neighbors=False):
        if warm: graph_page(self.settings, limit=200)
        forbidden = self.revoke(mode)
        counters = SourceReads()
        with counters.observe():
            result = (graph_neighbors(self.settings, 'document:' + str(self.ids[path_key(self.allowed)]))
                      if neighbors else graph_page(self.settings, limit=200))
        self.assert_no_access(counters, forbidden)
        self.assertIn('document:' + str(self.ids[path_key(self.allowed)]), {n['id'] for n in result['nodes']})
        self.assertGreater(counters.bytes[path_key(self.allowed)], 0, 'authorized control must perform a real read')
        return result, counters

    def test_exclude_names_cold_performs_zero_revoked_reads(self): self.exercise('name')
    def test_exclude_names_warm_performs_zero_revoked_reads(self): self.exercise('name', warm=True)
    def test_disabled_source_performs_zero_revoked_reads(self): self.exercise('disabled', warm=True)
    def test_replaced_source_root_performs_zero_old_root_reads(self): self.exercise('root', warm=True)
    def test_excluded_project_performs_zero_revoked_reads(self): self.exercise('project', warm=True)
    def test_replaced_project_collection_performs_zero_old_project_reads(self): self.exercise('project-root')
    def test_inactive_document_performs_zero_revoked_reads(self): self.exercise('inactive')
    def test_extension_policy_performs_zero_revoked_reads(self): self.exercise('extension')
    def test_directory_policy_performs_zero_revoked_reads(self): self.exercise('directory', warm=True)
    def test_environment_policy_performs_zero_revoked_reads(self): self.exercise('environment', warm=True)
    def test_excluded_upstream_blocks_profile_before_opening_either_file(self): self.exercise('upstream', warm=True)
    def test_neighbors_performs_zero_revoked_reads(self): self.exercise('name', warm=True, neighbors=True)

    def test_expanding_revoked_entity_does_not_open_it(self):
        graph_page(self.settings, limit=200)
        forbidden = self.revoke('name')
        counters = SourceReads()
        with counters.observe():
            result = graph_neighbors(self.settings, 'document:' + str(self.ids[path_key(self.secret)]))
        self.assertFalse(result['anchor_visible'])
        self.assertEqual(result['nodes'], [])
        self.assert_no_access(counters, forbidden)

    def test_linked_authorized_entity_expansion_hides_revoked_neighbor(self):
        anchor = 'document:' + str(self.ids[path_key(self.public)])
        self.assertTrue(graph_neighbors(self.settings, anchor)['edges'])
        forbidden = self.revoke('name')
        counters = SourceReads()
        with counters.observe():
            result = graph_neighbors(self.settings, anchor)
        self.assertTrue(result['anchor_visible'])
        self.assertEqual(result['edges'], [])
        self.assert_no_access(counters, forbidden)

    def test_public_only_filter_still_obeys_private_authority(self):
        forbidden = self.revoke('project')
        counters = SourceReads()
        with counters.observe():
            result = graph_page(self.settings, kind='vulnerability', limit=200)
        self.assertEqual(result['nodes'], [])
        self.assert_no_access(counters, forbidden)

    def test_explicit_sync_uses_the_same_pre_read_authority(self):
        forbidden = self.revoke('name')
        counters = SourceReads()
        with counters.observe():
            result = sync_graph(self.settings, max_inputs=1000)
        self.assertEqual(result['status'], 'ok')
        self.assert_no_access(counters, forbidden)
        self.assertTrue(graph_page(self.settings)['nodes'])

    @unittest.skipUnless(os.name == 'nt', 'Windows junction fixture')
    def test_project_root_junction_does_not_authorize_internal_memory(self):
        original_project = self.root / 'moved-project'
        self.project.rename(original_project)
        created = subprocess.run(['cmd', '/d', '/c', 'mklink', '/J', str(self.project), str(original_project)],
                                 capture_output=True, timeout=10)
        self.assertEqual(created.returncode, 0, created.stderr)
        try:
            for row in self.rows:
                if row['project_root_path']:
                    self.assertIsNone(get_document(self.settings, row['document_id']))
            self.assertEqual(search_documents(self.settings, 'ProjectFixture'), [])
        finally:
            self.project.rmdir()  # Only this exact generated junction; preserve target.
        self.assertTrue((original_project / 'README.md').exists())

    def test_read_queries_preserve_fixture_files_database_and_integrity(self):
        from hashlib import sha256
        sources = {Path(row['absolute_path']) for row in self.rows}
        before = {path:sha256(path.read_bytes()).hexdigest() for path in sources}
        database_hash = sha256(self.settings.database_path.read_bytes()).hexdigest()
        self.exercise('name', warm=True)
        stats(self.settings); recent_document_changes(self.settings)
        self.assertEqual(before, {path:sha256(path.read_bytes()).hexdigest() for path in sources})
        self.assertEqual(database_hash, sha256(self.settings.database_path.read_bytes()).hexdigest())
        with Database(self.settings.database_path, read_only=True) as db:
            self.assertEqual(db.one('PRAGMA integrity_check')[0], 'ok')
            self.assertEqual(db.query('PRAGMA foreign_key_check'), [])

    def test_missing_project_is_rejected_by_graph_metadata_before_file_checks(self):
        with Database(self.settings.database_path) as db:
            db.execute("UPDATE projects SET status='missing'")
        forbidden = {path_key(r['absolute_path']) for r in self.rows if r['project_root_path']}
        counters = SourceReads()
        with counters.observe():
            result = graph_page(self.settings, limit=200)
        self.assert_no_access(counters, forbidden)
        self.assertTrue(result['nodes'])

    def test_shared_predicates_are_safe_as_select_expressions(self):
        # WHERE order is not a security boundary. Evaluate predicates directly,
        # including nested profile inputs whose own policy is now revoked.
        from rabanito.source_files import direct_visibility_sql, file_visibility_sql, derived_visibility_sql
        for mode in ('name', 'upstream', 'project', 'disabled', 'root'):
            original = copy.deepcopy(self.settings.raw)
            forbidden = self.revoke(mode)
            counters = SourceReads()
            with counters.observe(), Database(self.settings.database_path, read_only=True) as db:
                register_project_visibility(db, self.settings)
                for predicate in (direct_visibility_sql, file_visibility_sql, derived_visibility_sql):
                    # Direct validation alone does not validate derived inputs.
                    denied = forbidden if mode != 'upstream' or predicate != direct_visibility_sql else {path_key(self.project / 'README.md')}
                    db.query('SELECT ' + predicate('d') + ' FROM documents d')
                    self.assert_no_access(counters, denied)
                    counters.opens.clear(); counters.reads.clear(); counters.bytes.clear()
            self.settings = Settings(self.root, original)

    def test_revocation_has_no_source_path_probes_before_authority(self):
        # Path resolution/lstat must not be used to decide metadata authority.
        forbidden = self.revoke('project-root') | self.revoke('root') | self.revoke('disabled')
        roots = (self.project, self.secret.parent.parent, self.extra.parent)
        original = Path.lstat
        def guarded(path, *args, **kwargs):
            if any(path_key(path) == path_key(root) or root in path.parents for root in roots):
                self.fail('revoked source metadata was probed: ' + path.name)
            return original(path, *args, **kwargs)
        counters = SourceReads()
        with counters.observe(), patch.object(Path, 'lstat', guarded):
            self.assertTrue(graph_page(self.settings, limit=200)['nodes'])
        self.assert_no_access(counters, forbidden)

    def test_stats_and_history_do_not_open_excluded_sources(self):
        forbidden = self.revoke('name')
        counters = SourceReads()
        with counters.observe():
            self.assertGreater(stats(self.settings)['documents_active'], 0)
            self.assertTrue(recent_document_changes(self.settings))
        self.assert_no_access(counters, forbidden)

    def test_http_graph_neighbors_stats_and_history_perform_zero_revoked_reads(self):
        graph_page(self.settings, limit=200)
        forbidden = self.revoke('name')
        class Handler(RabanitoHandler):
            settings = self.settings
            def log_message(self, *args): pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        counters = SourceReads()
        try:
            with counters.observe():
                for endpoint, payload in (
                    ('/api/knowledge-graph', {'kind':'document', 'limit':200}),
                    ('/api/knowledge-graph/neighbors', {'id':'document:' + str(self.ids[path_key(self.secret)])}),
                    ('/api/stats', None), ('/api/changes', None),
                ):
                    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=10)
                    try:
                        connection.request('POST' if payload is not None else 'GET', endpoint,
                                           json.dumps(payload) if payload is not None else None,
                                           {'Content-Type':'application/json', 'Origin':f'http://127.0.0.1:{server.server_port}'})
                        response = connection.getresponse()
                        body = response.read().decode('utf-8')
                        self.assertEqual(response.status, 200)
                        self.assertNotIn('RevokedFixture', body)
                        if endpoint.endswith('/neighbors'):
                            self.assertFalse(json.loads(body)['anchor_visible'])
                        if endpoint == '/api/knowledge-graph':
                            self.assertIn('AuthorizedFixture', body)
                    finally:
                        connection.close()
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=10)
        self.assert_no_access(counters, forbidden)
        self.assertGreater(counters.bytes[path_key(self.allowed)], 0)

    def test_filtered_counts_and_pagination_do_not_open_revoked_sources(self):
        forbidden = self.revoke('name')
        counters = SourceReads()
        with counters.observe():
            page = graph_page(self.settings, kind='document', query='Fixture', limit=1)
            ids, pages = set(), 0
            while True:
                ids.update(n['id'] for n in page['nodes']); pages += 1
                if not page['has_more']: break
                self.assertLess(pages, 30)
                page = graph_page(self.settings, kind='document', query='Fixture', limit=1, cursor=page['next_cursor'])
            graph_page(self.settings, kind='document', limit=0)  # Coverage/statistics-only context.
        self.assert_no_access(counters, forbidden)
        self.assertIn('document:' + str(self.ids[path_key(self.allowed)]), ids)

    def test_old_cursor_after_revocation_does_not_open_old_scope(self):
        first = graph_page(self.settings, kind='document', limit=1)
        self.assertTrue(first['next_cursor'])
        forbidden = self.revoke('root')
        counters = SourceReads()
        with counters.observe():
            with self.assertRaisesRegex(ValueError, 'graph_changed_or_cursor_scope_mismatch'):
                graph_page(self.settings, kind='document', limit=1, cursor=first['next_cursor'])
        self.assert_no_access(counters, forbidden)

    def test_authorized_sources_still_work_after_restoring_policy(self):
        original = copy.deepcopy(self.settings.raw)
        self.exercise('name', warm=True)
        self.settings = Settings(self.root, original)
        counters = SourceReads()
        with counters.observe():
            result = graph_page(self.settings, kind='document', limit=200)
        self.assertIn('document:' + str(self.ids[path_key(self.secret)]), {n['id'] for n in result['nodes']})
        self.assertGreater(counters.bytes[path_key(self.secret)], 0)


if __name__ == '__main__': unittest.main()
